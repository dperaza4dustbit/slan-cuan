"""One-prefix Pulp label access for ``lw.*`` / ``tl.*`` cutover.

Lightwell npm content historically used ``tl.*`` Pulp labels; writers now
prefer ``lw.*``. A given content unit should stay on **one** prefix family:

- If it already has any aliased ``tl.*`` values and no ``lw.*``, keep
  reading and writing ``tl.*``.
- If it has any aliased ``lw.*`` values (or no aliased labels yet), use
  ``lw.*``.
- Never dual-write both prefixes and never delete the other family's keys.

Callers pass canonical ``lw.<suffix>`` keys; helpers rewrite to the unit's
active prefix. Sidecar JSON (``compliance_level``) and
``*.tl-compliance.json`` filenames are unrelated and unchanged.
"""

from __future__ import annotations

#: Default / preferred prefix for new content.
CANONICAL_PREFIX = "lw."

#: Legacy prefix still present on older Pulp content.
LEGACY_PREFIX = "tl."

#: Suffixes that participate in the ``tl``/``lw`` alias map.
_ALIASED_SUFFIXES = frozenset(
    {
        "compliance_level",
        "compliance_oci_digest",
        "oci_registry_base",
        "attestation_oci_digest",
        "attestation_predicate_type",
        "sbom_oci_digest",
        "sbom_artifact_type",
        "sbom_attestation_oci_digest",
        "sbom_attestation_predicate_type",
    }
)


def _suffix(canonical_key: str) -> str | None:
    """Return the aliased suffix for a canonical ``lw.*`` key, or None."""
    if not canonical_key.startswith(CANONICAL_PREFIX):
        return None
    suffix = canonical_key[len(CANONICAL_PREFIX) :]
    if suffix not in _ALIASED_SUFFIXES:
        return None
    return suffix


def legacy_alias(canonical_key: str) -> str | None:
    """Return the ``tl.*`` twin for a canonical ``lw.*`` key, if aliased."""
    suffix = _suffix(canonical_key)
    if suffix is None:
        return None
    return f"{LEGACY_PREFIX}{suffix}"


def key_for_prefix(canonical_key: str, prefix: str) -> str:
    """Rewrite a canonical ``lw.*`` key into ``prefix`` + suffix.

    Non-aliased keys are returned unchanged.
    """
    suffix = _suffix(canonical_key)
    if suffix is None:
        return canonical_key
    return f"{prefix}{suffix}"


def resolve_prefix(labels: dict[str, str]) -> str:
    """Choose the single label prefix family for this content unit.

    Prefers ``lw.*`` when any aliased canonical key is set. Otherwise uses
    ``tl.*`` when any aliased legacy key is set. Otherwise defaults to
    ``lw.*`` for new content. Does not delete or migrate keys.
    """
    for suffix in _ALIASED_SUFFIXES:
        if labels.get(f"{CANONICAL_PREFIX}{suffix}"):
            return CANONICAL_PREFIX
    for suffix in _ALIASED_SUFFIXES:
        if labels.get(f"{LEGACY_PREFIX}{suffix}"):
            return LEGACY_PREFIX
    return CANONICAL_PREFIX


def get_label(labels: dict[str, str], canonical_key: str) -> str:
    """Read a label using the unit's active prefix family.

    Args:
        labels: Raw ``pulp_labels`` map from Pulp.
        canonical_key: Canonical ``lw.*`` key to resolve.

    Returns:
        The value under the active prefix, or ``""`` if unset.

    """
    prefix = resolve_prefix(labels)
    return labels.get(key_for_prefix(canonical_key, prefix)) or ""


def expand_for_write(
    labels: dict[str, str],
    *,
    existing_labels: dict[str, str] | None = None,
) -> dict[str, str]:
    """Map canonical ``lw.*`` write keys onto one active prefix family.

    Args:
        labels: Keys to write (callers pass canonical ``lw.*``).
        existing_labels: Current Pulp labels on the content unit (empty /
            None for creates). Selects ``tl.*`` vs ``lw.*`` via
            :func:`resolve_prefix`.

    Returns:
        A new dict with keys rewritten to the active prefix only — no
        dual-write, no deletes of the other family.

    """
    prefix = resolve_prefix(existing_labels or {})
    out: dict[str, str] = {}
    for key, value in labels.items():
        out[key_for_prefix(key, prefix)] = value
    return out
