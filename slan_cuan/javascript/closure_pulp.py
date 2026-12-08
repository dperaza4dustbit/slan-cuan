"""Pulp access and compliance-label syncing for npm closure.

Each npm package stored in Pulp carries two labels that record its
compliance state:

- the compliance level (L1, L2 or L3), and
- the digest of the published compliance document that level was taken from.

Several releases can run at once and touch the same package, and Pulp has no
atomic "update if unchanged" operation for labels. This module therefore uses
the digest as a lock. A writer claims the package by writing its digest,
reads the labels back to confirm the claim held, and only then raises the
level. Two rules keep concurrent writers from corrupting each other:

- A level is never lowered. If another release has already set a higher
  level, it stays.
- If a different digest ever appears after this writer has claimed the
  package, another writer has taken over. The sync stops with an error and
  the release should be retried. It does not retry on its own, because doing
  so would overwrite the other writer's claim.

The only condition retried automatically is a level that has not yet reached
the desired value even though this writer still holds the claim. Retries back
off with increasing delays, up to a configurable limit.

The module also provides small helpers for finding packages in a repository
and a general retry loop shared by the other closure modules.

Failures are reported as ``click.ClickException`` because these functions back
CLI commands. The label operations are built from single read and write calls
on the Pulp client, so all multi-step logic lives here.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Iterator

import click

from slan_cuan.javascript.closure_model import node_key
from slan_cuan.javascript.pulp_labels import (
    get_label,
    key_for_prefix,
    resolve_prefix,
)
from slan_cuan.pulp.clients.npm import PulpNpmClient
from slan_cuan.pulp.constants import NPM_CONTENT_API_PATH_TEMPLATE
from slan_cuan.pulp.exceptions import PulpError

#: Pulp label recording a package's sticky compliance level (L1/L2/L3).
#: Canonical ``lw.*`` key; storage may be ``tl.*`` on legacy units via
#: :mod:`slan_cuan.javascript.pulp_labels`.
COMPLIANCE_LABEL = "lw.compliance_level"

#: Pulp label recording the OCI digest a compliance-level claim is pinned
#: to -- the optimistic-lock value for the CAS protocol below.
COMPLIANCE_DIGEST_LABEL = "lw.compliance_oci_digest"

_LEVEL_RANKS = {"L1": 1, "L2": 2, "L3": 3}

#: Backoff base (seconds) between CAS retry rounds; round N sleeps
#: ``_RETRY_BACKOFF_SECONDS * N``.
_RETRY_BACKOFF_SECONDS = 0.2

#: Default CAS retry-round ceiling, matching the original script's
#: module-level ``CAS_MAX_RETRIES = int(os.environ.get(
#: "CLOSURE_CAS_MAX_RETRIES", "8"))``. Read once at import time and shared
#: by every closure CAS loop (this module's label CAS and
#: ``closure_oci``'s index/compliance CAS), each resolving it at call time
#: when ``max_retries`` is None; callers may still override per-call.
DEFAULT_CAS_MAX_RETRIES = int(os.environ.get("CLOSURE_CAS_MAX_RETRIES", "8"))


def run_cas_rounds(
    max_retries: int,
    round_fn: Callable[[int], tuple[bool, str]],
    *,
    retry_label: str,
) -> None:
    """Run ``round_fn`` up to ``max_retries`` times with linear backoff.

    ``round_fn(attempt)`` returns ``(succeeded, reason)``; ``reason``
    appears in the retry-echo or the final failure message. Returns on
    first success; raises ``click.ClickException`` if every round fails.

    Shared by every closure CAS loop (this module's label-sync round loop,
    and ``closure_oci``'s index-push and compliance-publish loops) so the
    retry/backoff/failure skeleton -- previously hand-rolled three times --
    lives in exactly one place.
    """
    for attempt in range(max_retries):
        ok, reason = round_fn(attempt)
        if ok:
            return
        if attempt + 1 >= max_retries:
            raise click.ClickException(
                f"{retry_label} failed after {max_retries} retries: {reason}"
            )
        click.echo(
            f"{retry_label} retry {attempt + 1}/{max_retries}: {reason}",
            err=True,
        )
        time.sleep(_RETRY_BACKOFF_SECONDS * (attempt + 1))


class ContentGone(Exception):
    """Internal signal: the content unit no longer resolves by href."""


def normalize_digest(digest: str) -> str:
    """Normalize a digest to ``sha256:<hex>`` form where recognizable.

    A bare 64-char hex string is prefixed with ``sha256:`` (lowercased).
    An already-prefixed digest, or anything else (empty, malformed), is
    passed through unchanged -- a direct port of the original script's
    ``normalize_digest``.
    """
    if not digest:
        return ""
    digest = digest.strip()
    if digest.startswith("sha256:"):
        return digest
    if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest.lower()):
        return "sha256:" + digest.lower()
    return digest


def level_rank(level: str) -> int:
    """Rank sticky compliance levels; unknown/empty sorts lowest."""
    return _LEVEL_RANKS.get(level or "", 0)


def monotone_target_level(current: str, desired: str) -> str:
    """Prefer the higher sticky level so concurrent writers never downgrade."""
    if not desired:
        return current or ""
    if level_rank(current) > level_rank(desired):
        return current
    return desired


def find_content_in_repo(
    client: PulpNpmClient, name: str, version: str, repo_version_href: str
) -> dict[str, object] | None:
    """Find a Pulp content row for name@version within a repo version.

    Thin wrapper over ``PulpNpmClient.find_by_name_version`` (Task 9 already
    does the pagination/ambiguity-check work) kept under this name so other
    callers (e.g. ``closure_oci.py``) use the same vocabulary as the
    original ``update-npm-closure`` script.
    """
    return client.find_by_name_version(name, version, repo_version_href)


def list_versions_in_repo(
    client: PulpNpmClient, name: str, repo_version_href: str
) -> list[dict[str, object]]:
    """List every Pulp content row for name within a repo version.

    Thin wrapper over ``PulpNpmClient.list_versions_by_name`` (same
    vocabulary convention as ``find_content_in_repo``), used by
    semver-range dependency resolution -- unlike ``find_content_in_repo``,
    this does not filter by an exact version, since a range spec is
    virtually never byte-identical to an installed version string.
    """
    return client.list_versions_by_name(name, repo_version_href)


def list_repo_packages(
    client: PulpNpmClient, repo: dict[str, object]
) -> Iterator[dict[str, object]]:
    """Yield a repo's latest-version content rows that have name + version.

    Port of the original script's ``list_repo_packages``, using
    ``PulpNpmClient.list_content`` for pagination instead of hand-rolled
    offset/limit looping.
    """
    list_url = NPM_CONTENT_API_PATH_TEMPLATE.format(domain=client._config.domain)
    rows = client.list_content(
        list_url, repository_version=str(repo["latest_version_href"])
    )
    for row in rows:
        name = row.get("name") or ""
        version = row.get("version") or ""
        if name and version:
            yield row


def read_pulp_labels(client: PulpNpmClient, content_href: str) -> dict[str, str]:
    """Fetch current labels for a content unit.

    Raises:
        ContentGone: The content unit no longer resolves (HTTP 404).

    """
    try:
        return client.get_labels(content_href)
    except PulpError as exc:
        if exc.status_code == 404:
            raise ContentGone from exc
        raise


def _labels_already_satisfied(
    cur_digest: str, cur_level: str, desired_digest: str, desired_level: str
) -> bool:
    """Return True when digest matches and level is already >= desired."""
    if cur_digest != desired_digest:
        return False
    if not desired_level:
        return True
    return level_rank(cur_level) >= level_rank(desired_level)


def _assert_digest_or_race(
    labels: dict[str, str], desired_digest: str, key: str, context: str
) -> None:
    """Require the digest label to equal ``desired_digest``; fail closed.

    Called only after this writer has claimed (or observed itself holding)
    the digest lock, so any other value means a concurrent writer has taken
    the lock (or it was cleared). Never retried: a retry round would
    re-claim and overwrite the other writer's digest.

    Raises:
        click.ClickException: A foreign or empty digest is present.

    """
    cur_digest = normalize_digest(get_label(labels, COMPLIANCE_DIGEST_LABEL))
    if cur_digest == desired_digest:
        return
    if cur_digest:
        raise click.ClickException(
            f"Pulp label digest race for {key} ({context}): wanted "
            f"{desired_digest}, found {cur_digest} "
            "(refusing overwrite; retry the release)"
        )
    raise click.ClickException(
        f"Pulp label digest race for {key} ({context}): wanted "
        f"{desired_digest}, found empty "
        "(refusing to continue; retry the release)"
    )


def _claim_compliance_digest(
    client: PulpNpmClient,
    content_href: str,
    desired_digest: str,
    key: str,
    labels: dict[str, str],
) -> None:
    """Swap the digest label ``observed`` -> ``desired_digest`` and verify.

    Uses the content unit's active prefix family (``lw.*`` or ``tl.*``) so
    a package that already carries ``tl.compliance_oci_digest`` is updated
    in place on that key — no dual-write, no delete of the other family.

    The observed value is whatever is on that storage key (``""`` if
    unset). It is passed as ``cas_digest`` so ``client.set_label`` writes
    only if the label still holds that value (or is empty).

    The post-write re-read/assert below still runs afterwards:
    ``set_label``'s own CAS check is a client-side read-then-write, not a
    single atomic server operation, so a writer can still slip in between
    its internal check and its POST.

    Raises:
        ContentGone: Content vanished before/at the CAS write (HTTP 404).
        click.ClickException: Another writer's digest won the CAS race, or
            any other Pulp error writing the digest label.

    """
    digest_key = key_for_prefix(COMPLIANCE_DIGEST_LABEL, resolve_prefix(labels))
    observed_digest = labels.get(digest_key, "")
    try:
        client.set_label(
            content_href,
            digest_key,
            desired_digest,
            cas_digest=observed_digest,
            cas_label_key=digest_key,
        )
    except PulpError as exc:
        if exc.status_code == 404:
            raise ContentGone from exc
        raise click.ClickException(
            f"Pulp label CAS write failed for {key} "
            f"({digest_key} -> {desired_digest}): {exc}"
        ) from exc
    click.echo(
        f"Updated {key} Pulp label {digest_key} -> {desired_digest}",
        err=True,
    )
    fresh = read_pulp_labels(client, content_href)
    _assert_digest_or_race(fresh, desired_digest, key, "after digest write")


def _reread_holding_digest(
    client: PulpNpmClient,
    content_href: str,
    desired_digest: str,
    key: str,
    context: str,
) -> str:
    """Re-read labels, requiring our digest is still held; return the level.

    Raises:
        ContentGone: Content vanished.
        click.ClickException: Another writer's digest has replaced ours.

    """
    labels = read_pulp_labels(client, content_href)
    _assert_digest_or_race(labels, desired_digest, key, context)
    return get_label(labels, COMPLIANCE_LABEL)


def _write_pulp_label(
    client: PulpNpmClient, content_href: str, key: str, value: str
) -> None:
    """Write a label, translating a 404 into ``ContentGone``.

    A monotonic-max write (unlike ``_claim_compliance_digest``'s equality
    CAS), so no ``cas_digest``/``cas_label_key`` is passed -- this just
    guards the write path the same way ``read_pulp_labels`` already
    guards the read path, so a concurrent content deletion abandons
    cleanly instead of propagating an uncaught ``PulpError``.

    Raises:
        ContentGone: The content unit no longer resolves (HTTP 404).
        PulpError: Any other failure, re-raised unchanged.

    """
    try:
        client.set_label(content_href, key, value)
    except PulpError as exc:
        if exc.status_code == 404:
            raise ContentGone from exc
        raise


def raise_compliance_level_if_higher(
    client: PulpNpmClient,
    content_href: str,
    cur_level: str,
    desired_level: str,
    key: str,
) -> None:
    """Write the level label only when the sticky target is strictly higher.

    Skips the write when a concurrent release already set a higher level
    (e.g. L3 while we wanted L2) -- levels are never written downward.
    Storage key follows the unit's active prefix (``lw.*`` or ``tl.*``).
    """
    target_level = monotone_target_level(cur_level, desired_level)
    if level_rank(cur_level) < level_rank(target_level):
        labels = read_pulp_labels(client, content_href)
        level_key = key_for_prefix(COMPLIANCE_LABEL, resolve_prefix(labels))
        _write_pulp_label(client, content_href, level_key, target_level)
        click.echo(
            f"Updated {key} Pulp label {level_key} -> {target_level} "
            f"(was {cur_level or '<unset>'})",
            err=True,
        )


def _final_labels_ok(
    client: PulpNpmClient,
    content_href: str,
    desired_digest: str,
    desired_level: str,
    key: str,
) -> bool:
    """Return True when digest is still ours and level is at least desired.

    Raises:
        ContentGone: Content vanished.
        click.ClickException: Another writer's digest has replaced ours.

    """
    cur_level = _reread_holding_digest(
        client, content_href, desired_digest, key, "final verify"
    )
    if not desired_level:
        return True
    return level_rank(cur_level) >= level_rank(desired_level)


def sync_content_pulp_labels(
    client: PulpNpmClient,
    content_href: str,
    repo_version_href: str,
    name: str,
    version: str,
    level: str,
    compliance_digest: str,
    *,
    max_retries: int | None = None,
) -> None:
    """Set Pulp compliance labels using the OCI digest as an optimistic lock.

    Pulp ``set_label`` is not atomic CAS. High-level protocol per round:

    1. Read current labels; return if already satisfied or if the content
       unit no longer exists. On a retry round (after this writer has
       already claimed/held the digest), a foreign or empty digest here
       fails closed instead of being re-claimed.
    2. Claim ``lw.compliance_oci_digest`` (if not already ours) and verify
       it stuck.
    3. Re-read under that digest; raise the level only if the sticky max
       needs it (never downgrades).
    4. Final verify digest + level; return on success. If the digest is
       still ours but the level has not yet reached ``desired_level``, back
       off and retry the whole round, up to ``max_retries`` times.

    Any foreign/empty digest seen after this writer's claim (steps 2-4, or
    step 1 of a later round) raises immediately -- never retried, since a
    retry would re-claim and silently overwrite the concurrent writer.

    Labels are read and written by ``content_href``. If ``content_href``
    404s, ``repo_version_href`` is used to look the package up by
    ``name@version`` (as the original script did on every read): when the
    package is absent from the repo version and this writer has not yet
    claimed the digest, there is nothing to label and the sync is a no-op.
    Otherwise -- the package still resolves under a different href (a stale
    href, e.g. after an upload replace), or the unit vanished after our
    claim -- the sync fails closed instead of silently writing no labels.

    Raises:
        click.ClickException: A concurrent writer's digest was seen after
            our claim (fail closed, no retry), the level verify never
            caught up within ``max_retries`` rounds, or ``content_href`` is
            stale/vanished mid-sync.

    """
    if max_retries is None:
        max_retries = DEFAULT_CAS_MAX_RETRIES
    desired_digest = normalize_digest(compliance_digest)
    if not desired_digest:
        return
    key = node_key(name, version)
    desired_level = level or ""
    # Set once we have claimed (or observed ourselves holding) the digest
    # lock. From then on, a foreign/empty digest is a lost race, not a
    # stale value to overwrite.
    holding = False

    def _round(attempt: int) -> tuple[bool, str]:
        nonlocal holding
        try:
            labels = read_pulp_labels(client, content_href)
            if holding:
                _assert_digest_or_race(
                    labels, desired_digest, key, f"retry round {attempt + 1}"
                )
            cur_digest = normalize_digest(
                get_label(labels, COMPLIANCE_DIGEST_LABEL)
            )
            cur_level = get_label(labels, COMPLIANCE_LABEL)

            if _labels_already_satisfied(
                cur_digest, cur_level, desired_digest, desired_level
            ):
                return True, ""

            if cur_digest != desired_digest:
                _claim_compliance_digest(
                    client,
                    content_href,
                    desired_digest,
                    key,
                    labels,
                )
            holding = True

            if not desired_level:
                return True, ""

            cur_level = _reread_holding_digest(
                client, content_href, desired_digest, key, "before level write"
            )
            raise_compliance_level_if_higher(
                client, content_href, cur_level, desired_level, key
            )

            if _final_labels_ok(
                client, content_href, desired_digest, desired_level, key
            ):
                return True, ""
            return False, (
                f"{key}: level not yet >= {desired_level} "
                f"(wanted digest {desired_digest})"
            )
        except ContentGone as exc:
            current = find_content_in_repo(
                client, name, version, repo_version_href
            )
            if current is None and not holding:
                # Package is not in this repo version: nothing to label
                # (matches the original script's no-op).
                click.echo(
                    f"Pulp label sync for {key} skipped: package not found "
                    "in the repo version; no labels written",
                    err=True,
                )
                return True, ""
            raise click.ClickException(
                f"Pulp label sync for {key} failed: content href "
                f"{content_href} not found"
                + (
                    f" (package now resolves to {current.get('pulp_href')})"
                    if current
                    else " (content vanished after the digest claim)"
                )
                + "; refusing to report success with no labels written"
            ) from exc

    run_cas_rounds(max_retries, _round, retry_label="Pulp label CAS")
