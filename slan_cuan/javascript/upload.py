"""javascript release upload command.

Uploads npm package tarballs to a Pulp npm repository via the synchronous
content upload API, applying the same idempotent exists/skip/replace/upload
decision tree as the bash originals it replaces: ``scripts/npm/npm-pulp-upload``
(the per-tarball loop) and ``scripts/npm/npm-release-upload`` (the thin
release-pipeline wrapper that decides whether to sign attestations first).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import click

from slan_cuan.http import parse_custom_headers
from slan_cuan.javascript import closure_pulp
from slan_cuan.javascript.attestation import publish_attestation, sign_package
from slan_cuan.javascript.closure_model import (
    assert_not_python_wheels_repository,
    node_key,
)
from slan_cuan.javascript.metadata import read_package_metadata
from slan_cuan.javascript.pulp_labels import expand_for_write, get_label
from slan_cuan.javascript.sbom import (
    is_lightwell_platform_package,
    publish_sbom,
    snapshot_auth_file,
)
from slan_cuan.models import GlobalContext
from slan_cuan.oci import OrasError
from slan_cuan.pulp import FILE_REPO_API_PATH_TEMPLATE, PulpConfig, PulpError
from slan_cuan.pulp.clients.npm import PulpNpmClient
from slan_cuan.pulp.constants import (
    NPM_REPO_API_PATH_TEMPLATE,
    TASK_POLL_TIMEOUT_SECONDS,
)
from slan_cuan.utils import compute_checksum

#: SLSA predicate URI port of npm-common.sh's DEFAULT_ATTESTATION_PREDICATE_TYPE.
DEFAULT_ATTESTATION_PREDICATE_TYPE = "https://slsa.dev/provenance/v1"
#: Port of generate-and-sign-npm-attestations' BUILD_TYPE default.
DEFAULT_BUILD_TYPE = "https://konflux-ci.dev/NpmPackageBuild@v1"
#: Port of generate-and-sign-npm-attestations' BUILDER_ID default.
DEFAULT_BUILDER_ID = "https://konflux-ci.dev/calunga"
#: Port of generate-and-sign-npm-attestations' COSIGN_SECRET_DIR default.
DEFAULT_COSIGN_SECRET_DIR = Path("/etc/cosign-secret")

#: Pulp label key npm-pulp-upload sets from a *.tl-compliance.json sidecar.
COMPLIANCE_LABEL_KEY = "lw.compliance_level"
_COMPLIANCE_LEVEL_RE = re.compile(r"L[123]")
_MAX_COMPLIANCE_SIDECAR_BYTES = 1_048_576  # 1 MiB
_UNSAFE_SEGMENT_RE = re.compile(r"[^A-Za-z0-9._@+-]+")


def _safe_segment(value: str) -> str:
    r"""Collapse a package-controlled string into one safe path segment.

    Port of npm-pulp-upload's ``safe_segment`` — strips anything outside
    the allowed charset so '/', '\\', '..' etc. in a package name/version
    cannot manipulate the Pulp relative_path.
    """
    out = _UNSAFE_SEGMENT_RE.sub("_", value).strip()
    if not out or out in (".", ".."):
        return "unknown"
    return out


def _sidecar_path(tgz_path: Path) -> Path:
    """Return the *.tl-compliance.json sidecar path for a .tgz file."""
    return tgz_path.with_suffix(".tl-compliance.json")


def _validate_compliance_sidecar(sidecar: Path) -> str | None:
    """Validate a compliance sidecar and return its compliance_level.

    Returns None when the sidecar does not exist.

    Raises:
        click.ClickException: If the sidecar is oversized, malformed, or its
            compliance_level is not one of L1/L2/L3.

    """
    if not sidecar.is_file():
        return None

    size = sidecar.stat().st_size
    if size > _MAX_COMPLIANCE_SIDECAR_BYTES:
        raise click.ClickException(
            f"compliance sidecar {sidecar} is {size} bytes "
            f"(max {_MAX_COMPLIANCE_SIDECAR_BYTES})"
        )

    try:
        data = json.loads(sidecar.read_text())
    except (OSError, json.JSONDecodeError) as e:
        raise click.ClickException(
            f"invalid compliance sidecar {sidecar}: {e}"
        ) from e

    if not isinstance(data, dict):
        raise click.ClickException(
            f"invalid compliance sidecar {sidecar}: sidecar root must be a "
            "JSON object"
        )

    level = data.get("compliance_level")
    if not isinstance(level, str) or not _COMPLIANCE_LEVEL_RE.fullmatch(level):
        raise click.ClickException(
            f"invalid compliance sidecar {sidecar}: compliance_level must "
            "be L1, L2, or L3"
        )
    return level


def _resolve_repository(
    client: PulpNpmClient, config: PulpConfig, name: str
) -> tuple[str, str]:
    """Resolve an npm repository's href and latest_version_href by name.

    Called fresh before each existence check (mirrors npm-pulp-upload's
    ``refresh_repository_version``) so uploads made earlier in the same run
    are visible to subsequent existence checks.

    Raises:
        click.ClickException: If the repository, its href, or its
            latest_version_href cannot be found.

    """
    url = NPM_REPO_API_PATH_TEMPLATE.format(domain=config.domain)
    rows = client.list_content(url, name=name)
    matches = [row for row in rows if row.get("name") == name]
    if not matches:
        raise click.ClickException(
            f"npm repository '{name}' not found. Check --pulp-repository."
        )
    row = matches[0]
    repo_href = row.get("pulp_href")
    version_href = row.get("latest_version_href")
    if not repo_href:
        raise click.ClickException(f"npm repository '{name}' has no pulp_href.")
    if not version_href:
        raise click.ClickException(
            f"npm repository '{name}' has no latest_version_href."
        )
    return str(repo_href), str(version_href)


def _resolve_file_repository_href(
    client: PulpNpmClient, config: PulpConfig, name: str
) -> str:
    """Resolve a Pulp File repository's href by name.

    Raises:
        click.ClickException: If the repository or its href cannot be found.

    """
    url = FILE_REPO_API_PATH_TEMPLATE.format(domain=config.domain)
    rows = client.list_content(url, name=name)
    matches = [row for row in rows if row.get("name") == name]
    if not matches:
        raise click.ClickException(
            f"file repository '{name}' not found. Check --pulp-file-repository."
        )
    href = matches[0].get("pulp_href")
    if not href:
        raise click.ClickException(f"file repository '{name}' has no pulp_href.")
    return str(href)


def _replace_existing_content(
    client: PulpNpmClient, repo_href: str, content_href: str
) -> None:
    """Remove mismatched content, destroy its version history, orphan-clean.

    Port of npm-pulp-upload's ``replace_existing_package``, delegating
    to the shared :meth:`PulpClientBase.replace_content_units` (which
    also re-lists versions after each destroy round and verifies the
    unit is really gone before the caller re-uploads).
    """
    client.replace_content_units(repo_href, [content_href])


def _upload_sidecar_best_effort(
    client: PulpNpmClient,
    file_repo_href: str | None,
    sidecar: Path,
    name: str,
    version: str,
) -> None:
    """Best-effort sidecar upload: warn and continue on PulpError.

    Matches npm-pulp-upload's ``upload_compliance_sidecar`` (bash
    ``|| echo "WARNING..."``) — never fails the enclosing package.
    """
    if file_repo_href is None or not sidecar.is_file():
        return
    digest = compute_checksum(sidecar, "sha256")
    relative_path = (
        f"npm-tl-compliance/{_safe_segment(name)}/{_safe_segment(version)}/"
        f"{digest}/{sidecar.name}"
    )
    try:
        client.upload_file_content(sidecar, file_repo_href, relative_path)
        click.echo(f"Uploaded compliance sidecar {sidecar} -> {relative_path}")
    except PulpError:
        click.echo(f"WARNING: could not upload compliance sidecar {sidecar}")


def _apply_compliance_label_sticky(
    client: PulpNpmClient,
    content_href: str,
    name: str,
    version: str,
    desired_level: str,
) -> None:
    """Raise the Pulp compliance label on existing content, never downgrade.

    Used on the identical-content skip path, where the content unit already
    exists and may already carry a higher sticky level than this upload
    run's sidecar claims (e.g. previously raised to L3 by ``javascript
    closure update``'s CAS protocol while this re-upload's sidecar still says a
    stale/placeholder L1). Delegates the read-current/rank-compare/
    conditional-write to ``closure_pulp``'s existing sticky-max machinery
    so this path enforces the same "never write compliance_level downward"
    invariant as the rest of the compliance-label CAS protocol.

    If the content unit 404s (it was resolved moments earlier, so it was
    deleted or replaced concurrently), the file fails: the skip path reports
    "identical content already in Pulp", which is no longer true, and
    carrying on would leave the unit without its compliance label while
    reporting success. Failing the file lets the next upload run retry it.

    Raises:
        click.ClickException: The content unit no longer resolves.

    """
    key = node_key(name, version)
    try:
        cur_labels = closure_pulp.read_pulp_labels(client, content_href)
        # One-prefix cutover: tl.*-only units store compliance_level under
        # tl.*; a raw .get(lw.*) would see "" and could downgrade.
        cur_level = get_label(cur_labels, closure_pulp.COMPLIANCE_LABEL)
        closure_pulp.raise_compliance_level_if_higher(
            client, content_href, cur_level, desired_level, key
        )
    except closure_pulp.ContentGone as exc:
        raise click.ClickException(
            f"{key} content unit {content_href} vanished before the "
            "compliance label update; label not written"
        ) from exc


def _publish_attestation_if_present(
    client: PulpNpmClient,
    tgz_path: Path,
    content_href: str,
    name: str,
    version: str,
    *,
    attestation_prefix: str,
    require_attestations: bool,
    registry_auth_file: Path | None,
    verbose: bool,
) -> bool:
    """Publish a package's attestation OCI artifact if its .att exists.

    Returns False (caller fails the file) when REQUIRE_ATTESTATIONS is set
    and the .att is missing, or when the publish itself fails. Returns True
    on an unenforced skip or a successful publish. With no attestation
    prefix configured there is nowhere to publish, so this is a no-op even
    if a stray ``.att`` exists (the command already rejects
    ``--require-attestations`` without a prefix).
    """
    if not attestation_prefix:
        return True

    att_path = tgz_path.with_name(tgz_path.name + ".att")
    if not att_path.is_file():
        if require_attestations:
            click.echo(
                f"ERROR: --require-attestations is set but missing {att_path}"
            )
            return False
        click.echo(f"  No {att_path}; skipping attestation OCI publish")
        return True

    try:
        publish_attestation(
            client,
            tgz_path,
            content_href,
            attestation_image_prefix=attestation_prefix,
            predicate_type=DEFAULT_ATTESTATION_PREDICATE_TYPE,
            name=name,
            version=version,
            auth_file=registry_auth_file,
            verbose=verbose,
        )
    except (PulpError, OrasError) as e:
        click.echo(f"ERROR: failed to publish attestation for {tgz_path}: {e}")
        return False
    return True


def _publish_sbom_if_configured(
    client: PulpNpmClient,
    tgz_path: Path,
    content_href: str,
    name: str,
    version: str,
    *,
    sbom_prefix: str,
    images_txt: Path,
    sbom_cache_dir: Path,
    sbom_repository_url: str | None,
    cosign_key_path: Path | None,
    cosign_secret_dir: Path,
    build_type: str,
    builder_id: str,
    release_time: str | None,
    registry_auth_file: Path | None,
    verbose: bool,
) -> bool:
    """Publish CycloneDX SBOM when a compliance/attestation prefix is set.

    Port of npm-pulp-upload's ``publish_sbom_if_present``: with no prefix
    this is a no-op. With a prefix, a matching CycloneDX referrer and
    ``sbom_repository_url`` are required (fail closed) for main packages.
    Lightwell platform packages (``@lightwell/*``) are SPDX-only in the
    factory and skip CycloneDX discover/publish.
    """
    if not sbom_prefix:
        return True
    if is_lightwell_platform_package(name):
        click.echo(
            f"Skipping CycloneDX SBOM for platform package {name}@{version} "
            "(factory emits CDX for the main product only)"
        )
        return True
    if not sbom_repository_url:
        click.echo(
            f"ERROR: failed to publish SBOM for {tgz_path}: "
            "--sbom-repository-url is required when an OCI prefix is set"
        )
        return False

    try:
        publish_sbom(
            client,
            tgz_path,
            content_href,
            name=name,
            version=version,
            sbom_image_prefix=sbom_prefix,
            images_txt=images_txt,
            cosign_key_path=cosign_key_path,
            cosign_secret_dir=cosign_secret_dir,
            predicate_type=DEFAULT_ATTESTATION_PREDICATE_TYPE,
            build_type=build_type,
            builder_id=builder_id,
            release_time=release_time,
            repository_url=sbom_repository_url,
            cache_dir=sbom_cache_dir,
            auth_file=registry_auth_file,
            verbose=verbose,
        )
    except (PulpError, OrasError, click.ClickException) as e:
        msg = e.message if isinstance(e, click.ClickException) else str(e)
        click.echo(f"ERROR: failed to publish SBOM for {tgz_path}: {msg}")
        return False
    return True


def _process_one(
    client: PulpNpmClient,
    config: PulpConfig,
    tgz_path: Path,
    *,
    pulp_repository: str,
    file_repo_href: str | None,
    allow_content_replace: bool,
    attestation_prefix: str | None,
    require_attestations: bool,
    images_txt: Path,
    sbom_cache_dir: Path,
    sbom_repository_url: str | None,
    cosign_key_path: Path | None,
    cosign_secret_dir: Path,
    build_type: str,
    builder_id: str,
    release_time: str | None,
    registry_auth_file: Path | None,
    verbose: bool,
) -> str:
    """Process one .tgz: exists-check, skip/replace/upload, attestation, SBOM.

    Returns "uploaded", "skipped", or "failed". Never raises — every error
    path is caught here so one bad file never aborts the batch. The catch
    is intentionally broad (not just PulpError/click.ClickException):
    reading a corrupt/truncated/non-gzip .tgz can raise tarfile.TarError
    (or other unexpected errors from a malformed Pulp response), and the
    bash original never aborts its loop for a single bad file either
    (``tar -xOf ... || true``-style per-file guards throughout).
    """
    try:
        return _process_one_inner(
            client,
            config,
            tgz_path,
            pulp_repository=pulp_repository,
            file_repo_href=file_repo_href,
            allow_content_replace=allow_content_replace,
            attestation_prefix=attestation_prefix,
            require_attestations=require_attestations,
            images_txt=images_txt,
            sbom_cache_dir=sbom_cache_dir,
            sbom_repository_url=sbom_repository_url,
            cosign_key_path=cosign_key_path,
            cosign_secret_dir=cosign_secret_dir,
            build_type=build_type,
            builder_id=builder_id,
            release_time=release_time,
            registry_auth_file=registry_auth_file,
            verbose=verbose,
        )
    except click.ClickException as e:
        click.echo(f"ERROR: {tgz_path}: {e.message}")
        return "failed"
    except Exception as e:
        # Intentionally broad: see docstring — one bad file must never
        # abort the batch, whatever kind of error it raises.
        click.echo(f"ERROR: {tgz_path}: {e}")
        return "failed"


def _process_one_inner(
    client: PulpNpmClient,
    config: PulpConfig,
    tgz_path: Path,
    *,
    pulp_repository: str,
    file_repo_href: str | None,
    allow_content_replace: bool,
    attestation_prefix: str | None,
    require_attestations: bool,
    images_txt: Path,
    sbom_cache_dir: Path,
    sbom_repository_url: str | None,
    cosign_key_path: Path | None,
    cosign_secret_dir: Path,
    build_type: str,
    builder_id: str,
    release_time: str | None,
    registry_auth_file: Path | None,
    verbose: bool,
) -> str:
    name, version = read_package_metadata(tgz_path)
    compliance_level = _validate_compliance_sidecar(_sidecar_path(tgz_path))

    click.echo(f"Checking if {name}@{version} ({tgz_path}) exists in Pulp...")
    repo_href, version_href = _resolve_repository(client, config, pulp_repository)
    existing = client.find_by_name_version(name, version, version_href)

    def _after_content(content_href: str) -> bool:
        if not _publish_attestation_if_present(
            client,
            tgz_path,
            content_href,
            name,
            version,
            attestation_prefix=attestation_prefix or "",
            require_attestations=require_attestations,
            registry_auth_file=registry_auth_file,
            verbose=verbose,
        ):
            return False
        if not _publish_sbom_if_configured(
            client,
            tgz_path,
            content_href,
            name,
            version,
            sbom_prefix=attestation_prefix or "",
            images_txt=images_txt,
            sbom_cache_dir=sbom_cache_dir,
            sbom_repository_url=sbom_repository_url,
            cosign_key_path=cosign_key_path,
            cosign_secret_dir=cosign_secret_dir,
            build_type=build_type,
            builder_id=builder_id,
            release_time=release_time,
            registry_auth_file=registry_auth_file,
            verbose=verbose,
        ):
            return False
        _upload_sidecar_best_effort(
            client, file_repo_href, _sidecar_path(tgz_path), name, version
        )
        return True

    if existing is not None:
        content_href = existing.get("pulp_href")
        if not content_href:
            click.echo(f"ERROR: no pulp_href for existing {name}@{version}")
            return "failed"
        content_href = str(content_href)
        # Port of the bash original's fallback: the Pulp npm list response
        # has been observed omitting `artifact`, so fetch the content
        # detail record by href when (and only when) it's missing.
        artifact_href = existing.get("artifact")
        if not artifact_href:
            artifact_href = client.get_content(content_href).get("artifact")
        if not artifact_href:
            click.echo(f"ERROR: no artifact href for existing {name}@{version}")
            return "failed"

        local_sha = compute_checksum(tgz_path, "sha256")
        remote_sha = client.get_artifact_sha256(str(artifact_href))

        if remote_sha == local_sha:
            click.echo(
                f"Skipping upload of {tgz_path} - identical content already "
                "in Pulp"
            )
            if compliance_level:
                _apply_compliance_label_sticky(
                    client, content_href, name, version, compliance_level
                )
            if not _after_content(content_href):
                return "failed"
            return "skipped"

        if not allow_content_replace:
            click.echo(
                f"ERROR: {name}@{version} digest mismatch and "
                "--allow-content-replace is not set"
            )
            return "failed"
        _replace_existing_content(client, repo_href, content_href)

    labels = (
        expand_for_write({COMPLIANCE_LABEL_KEY: compliance_level})
        if compliance_level
        else None
    )
    content_unit = client.upload_content(tgz_path, name, version, labels=labels)
    client.modify_repository(repo_href, [content_unit.pulp_href])
    click.echo(f"Uploaded {tgz_path} -> {content_unit.pulp_href}")

    if not _after_content(content_unit.pulp_href):
        return "failed"
    return "uploaded"


def _print_dry_run(
    tgz_files: list[Path],
    *,
    pulp_url: str,
    pulp_repository: str,
    pulp_file_repository: str | None,
    attestation_prefix: str | None,
    sbom_repository_url: str | None,
    allow_content_replace: bool,
) -> None:
    """Describe what ``upload`` would do, without signing or any I/O."""
    for tgz_path in tgz_files:
        click.echo(
            f"Would upload {tgz_path} to Pulp npm repository "
            f"{pulp_repository} at {pulp_url}"
        )
        sidecar = _sidecar_path(tgz_path)
        if sidecar.exists():
            target = (
                f"and upload it to Pulp file repository {pulp_file_repository}"
                if pulp_file_repository
                else "(no --pulp-file-repository; sidecar upload skipped)"
            )
            click.echo(f"Would apply compliance label from {sidecar} {target}")
        if attestation_prefix:
            click.echo(
                f"Would sign {tgz_path} and publish its attestation under "
                f"{attestation_prefix}"
            )
            # Dry-run does not open tarballs (no metadata I/O). Platform
            # @lightwell/* skips are applied on the real upload path only.
            repo = sbom_repository_url or "<missing --sbom-repository-url>"
            click.echo(
                f"Would discover, sign, and publish CycloneDX SBOM under "
                f"{attestation_prefix} (SBOM required for main packages; "
                f"@lightwell/* platform packages skipped; "
                f"repository_url={repo})"
            )
    if allow_content_replace:
        click.echo(
            "Would replace existing same name@version content on digest "
            "mismatch (--allow-content-replace)"
        )


def _print_summary(
    uploaded: list[Path], skipped: list[Path], failed: list[Path]
) -> None:
    """Print the three-section Uploaded/Skipped/Failed summary."""
    click.echo("")
    click.echo("==============================")
    click.echo("  npm Pulp Upload Summary")
    click.echo("==============================")
    click.echo(f"Uploaded ({len(uploaded)}):")
    for f in uploaded:
        click.echo(f"  - {f}")
    click.echo(f"Skipped - already in Pulp ({len(skipped)}):")
    for f in skipped:
        click.echo(f"  - {f}")
    click.echo(f"Failed ({len(failed)}):")
    for f in failed:
        click.echo(f"  - {f}")


@click.command("upload")
@click.option(
    "--pulp-url",
    required=True,
    type=str,
    help="Pulp instance base URL (e.g. https://pulp.example.com).",
)
@click.option(
    "--pulp-repository",
    required=True,
    type=str,
    help="Pulp npm repository name to upload to.",
)
@click.option(
    "--pulp-file-repository",
    type=str,
    default=None,
    help=(
        "Optional Pulp File repository name for *.tl-compliance.json "
        "sidecar uploads. When unset, sidecar uploads are skipped "
        "(compliance labels still apply)."
    ),
)
@click.option(
    "--pulp-domain",
    required=True,
    type=str,
    help="Pulp domain for hosted content API (e.g. 'lightwell').",
)
@click.option(
    "--pulp-auth-type",
    type=click.Choice(["tbr", "cert"], case_sensitive=False),
    default="tbr",
    help="Pulp authentication method.",
)
@click.option(
    "--pulp-username",
    type=str,
    default=None,
    help="Username for TBR basic auth.",
)
@click.option(
    "--pulp-password",
    type=str,
    default=None,
    help="Password for TBR basic auth.",
)
@click.option(
    "--pulp-client-cert",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Client certificate path for entitlement cert auth.",
)
@click.option(
    "--pulp-client-key",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Client key path for entitlement cert auth.",
)
@click.option(
    "--pulp-task-timeout",
    type=click.FloatRange(min=1.0),
    default=TASK_POLL_TIMEOUT_SECONDS,
    show_default=True,
    help="Maximum time in seconds to wait for asynchronous Pulp tasks.",
)
@click.option(
    "--pulp-max-total-task-timeout",
    type=click.FloatRange(min=1.0),
    default=None,
    help=(
        "Absolute maximum time in seconds across all Pulp task state and "
        "blocker timeout resets. Defaults to twice the task timeout."
    ),
)
@click.option(
    "--pulp-custom-headers",
    default="",
    help=(
        "Custom HTTP headers to send on repository modify "
        "(CRLF/newline-delimited 'Key: Value' or JSON)."
    ),
)
@click.option(
    "--insecure",
    is_flag=True,
    default=False,
    help="Disable TLS certificate verification.",
)
@click.option(
    "--files-dir",
    required=True,
    type=click.Path(exists=True, path_type=Path),
    help="Directory tree containing *.tgz npm package tarballs.",
)
@click.option(
    "--allow-content-replace",
    is_flag=True,
    default=False,
    help=(
        "Replace same name@version content in Pulp when the local tarball "
        "sha256 differs (targeted orphan cleanup of that content unit "
        "only). Default: fail on digest mismatch."
    ),
)
@click.option(
    "--attestation-image-prefix",
    type=str,
    default=None,
    help=(
        "OCI repo prefix for attestation publish. Falls back to "
        "--compliance-image-prefix when unset. Empty skips sign + publish."
    ),
)
@click.option(
    "--compliance-image-prefix",
    type=str,
    default=None,
    help="Fallback OCI repo prefix for attestation publish (see above).",
)
@click.option(
    "--sbom-repository-url",
    type=str,
    default=None,
    help=(
        "Customer-facing distribution URL. Required when an OCI prefix is "
        "set: the CycloneDX purl repository_url qualifier must match "
        "exactly (fail closed). A matching CycloneDX referrer is also "
        "required whenever an OCI prefix is set."
    ),
)
@click.option(
    "--require-attestations",
    is_flag=True,
    default=False,
    help="Fail when signing material or .att files are missing.",
)
@click.option(
    "--cosign-key-path",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help=(
        "Local cosign keyfile override (default: <cosign-secret-dir>/cosign.key)."
    ),
)
@click.option(
    "--cosign-secret-dir",
    type=click.Path(path_type=Path),
    default=DEFAULT_COSIGN_SECRET_DIR,
    show_default=True,
    help=(
        "Directory holding cosign signing secrets (cosign.key, SIGN_KEY, "
        "REKOR_URL)."
    ),
)
@click.option(
    "--build-type",
    type=str,
    default=DEFAULT_BUILD_TYPE,
    show_default=True,
    help="SLSA buildDefinition.buildType URI.",
)
@click.option(
    "--builder-id",
    type=str,
    default=DEFAULT_BUILDER_ID,
    show_default=True,
    help="SLSA runDetails.builder.id URI.",
)
@click.option(
    "--release-time",
    type=str,
    default=None,
    help="Optional RFC3339 timestamp for runDetails.metadata.finishedOn.",
)
@click.pass_obj
def upload(
    ctx: GlobalContext,
    pulp_url: str,
    pulp_repository: str,
    pulp_file_repository: str | None,
    pulp_domain: str,
    pulp_auth_type: str,
    pulp_username: str | None,
    pulp_password: str | None,
    pulp_client_cert: Path | None,
    pulp_client_key: Path | None,
    pulp_task_timeout: float,
    pulp_max_total_task_timeout: float | None,
    pulp_custom_headers: str,
    insecure: bool,
    files_dir: Path,
    allow_content_replace: bool,
    attestation_image_prefix: str | None,
    compliance_image_prefix: str | None,
    sbom_repository_url: str | None,
    require_attestations: bool,
    cosign_key_path: Path | None,
    cosign_secret_dir: Path,
    build_type: str,
    builder_id: str,
    release_time: str | None,
) -> None:
    """Upload npm package tarballs to a Pulp npm repository."""
    assert_not_python_wheels_repository(pulp_repository)
    pulp_file_repository = (
        pulp_file_repository.strip() or None if pulp_file_repository else None
    )
    attestation_prefix = (
        attestation_image_prefix or compliance_image_prefix or ""
    ).strip() or None
    sbom_repository_url = (
        sbom_repository_url.strip() or None if sbom_repository_url else None
    )

    if not attestation_prefix and require_attestations:
        raise click.ClickException(
            "--require-attestations is set but neither "
            "--attestation-image-prefix nor --compliance-image-prefix was "
            "provided"
        )
    if attestation_prefix and not sbom_repository_url:
        raise click.ClickException(
            "--sbom-repository-url is required when "
            "--attestation-image-prefix or --compliance-image-prefix is set"
        )

    tgz_files = sorted(files_dir.rglob("*.tgz"))
    if not tgz_files:
        raise click.ClickException(f"No .tgz packages under {files_dir}")

    images_txt = files_dir.parent / "images.txt"
    # Under files_dir like bash; upload only globs *.tgz so cache is ignored.
    sbom_cache_dir = files_dir / ".sbom-cache"

    if ctx.dry_run:
        # Side-effect-free preview, matching extract's dry-run convention:
        # exit before any signing, Pulp, or OCI call.
        _print_dry_run(
            tgz_files,
            pulp_url=pulp_url,
            pulp_repository=pulp_repository,
            pulp_file_repository=pulp_file_repository,
            attestation_prefix=attestation_prefix,
            sbom_repository_url=sbom_repository_url,
            allow_content_replace=allow_content_replace,
        )
        return

    # Credentials check runs after the dry-run exit so previews need no secrets.
    # Fail closed like the legacy task (which required both secret files).
    if pulp_auth_type.lower() == "tbr" and not (
        (pulp_username or "").strip() and (pulp_password or "").strip()
    ):
        raise click.ClickException(
            "Pulp credentials missing or empty: --pulp-username and "
            "--pulp-password are required for --pulp-auth-type=tbr"
        )

    # Registry auth for the attestation push, same multi-auth selection the
    # legacy task did via select-oci-auth + --registry-config.
    registry_auth_file = (
        snapshot_auth_file(attestation_prefix) if attestation_prefix else None
    )
    try:
        if attestation_prefix:
            click.echo(
                "Generating npm package attestations "
                f"(prefix={attestation_prefix})"
            )
            for tgz_path in tgz_files:
                sign_package(
                    tgz_path,
                    predicate_type=DEFAULT_ATTESTATION_PREDICATE_TYPE,
                    build_type=build_type,
                    builder_id=builder_id,
                    cosign_key_path=cosign_key_path,
                    cosign_secret_dir=cosign_secret_dir,
                    release_time=release_time,
                    require_attestations=require_attestations,
                )

        ca_cert = ctx.ca_cert if ctx.ca_cert and ctx.ca_cert.exists() else None
        config = PulpConfig(
            base_url=pulp_url,
            verify_ssl=not insecure,
            ca_cert=ca_cert,
            domain=pulp_domain,
            auth_type=pulp_auth_type,
            username=pulp_username,
            password=pulp_password,
            client_cert=pulp_client_cert,
            client_key=pulp_client_key,
            task_timeout=pulp_task_timeout,
            max_total_task_timeout=pulp_max_total_task_timeout,
            custom_headers=parse_custom_headers(pulp_custom_headers),
            verbose=ctx.verbose,
        )

        uploaded: list[Path] = []
        skipped: list[Path] = []
        failed: list[Path] = []

        with PulpNpmClient(config, pulp_repository) as client:
            file_repo_href = (
                _resolve_file_repository_href(
                    client, config, pulp_file_repository
                )
                if pulp_file_repository
                else None
            )

            for tgz_path in tgz_files:
                status = _process_one(
                    client,
                    config,
                    tgz_path,
                    pulp_repository=pulp_repository,
                    file_repo_href=file_repo_href,
                    allow_content_replace=allow_content_replace,
                    attestation_prefix=attestation_prefix,
                    require_attestations=require_attestations,
                    images_txt=images_txt,
                    sbom_cache_dir=sbom_cache_dir,
                    sbom_repository_url=sbom_repository_url,
                    cosign_key_path=cosign_key_path,
                    cosign_secret_dir=cosign_secret_dir,
                    build_type=build_type,
                    builder_id=builder_id,
                    release_time=release_time,
                    registry_auth_file=registry_auth_file,
                    verbose=ctx.verbose,
                )
                {"uploaded": uploaded, "skipped": skipped, "failed": failed}[
                    status
                ].append(tgz_path)

    finally:
        if registry_auth_file is not None:
            registry_auth_file.unlink(missing_ok=True)
    _print_summary(uploaded, skipped, failed)

    if failed:
        raise click.ClickException(f"{len(failed)} upload(s) failed")
