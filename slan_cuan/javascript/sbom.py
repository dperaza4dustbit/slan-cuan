"""CycloneDX SBOM discover, sign, and publish for npm packages.

Direct port of ``scripts/npm/npm-sbom-publish``: discover a CycloneDX
referrer on the snapshot image, match it by identity (and optional
``repository_url``), sign with cosign (DSSE), push CDX + attestation to
the compliance Quay prefix, and label the Pulp content unit.

Main product packages require a matching CycloneDX referrer (fail closed).
Lightwell platform packages (``@lightwell/*``) are SPDX-only in the
factory and skip CycloneDX publish.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import unquote

import click

from slan_cuan import oci
from slan_cuan.javascript.attestation import (
    DEFAULT_ATTESTATION_ARTIFACT_TYPE,
    normalize_oci_registry_base,
    oci_package_tag,
    sign_blob,
)
from slan_cuan.javascript.pulp_labels import expand_for_write
from slan_cuan.models import parse_image_ref
from slan_cuan.pulp.clients.npm import PulpNpmClient
from slan_cuan.pulp.exceptions import PulpError
from slan_cuan.utils import safe_json_load

#: CycloneDX JSON artifact type (oras discover / push).
DEFAULT_SBOM_ARTIFACT_TYPE = "application/vnd.cyclonedx+json"
#: Layer media type when pushing the CycloneDX document.
DEFAULT_SBOM_MEDIA_TYPE = "application/vnd.cyclonedx+json"
#: DSSE envelope artifact type for the signed SBOM (same as package .att).
DEFAULT_SBOM_ATTESTATION_ARTIFACT_TYPE = DEFAULT_ATTESTATION_ARTIFACT_TYPE
#: Reject oversized pulled SBOM blobs (16 MiB).
MAX_SBOM_BYTES = 16 * 1024 * 1024

#: Lightwell Tier B/C platform packages (``@lightwell/<name>-linux-x64``).
#: npm-builder emits CycloneDX for the main product only; platform siblings
#: stay SPDX-only (no community ancestor / OSV subject). Upload must not
#: require a CycloneDX referrer for these names.
_LIGHTWELL_PLATFORM_SCOPE = "@lightwell/"

_DIGEST_DIR_RE = re.compile(r"^sha256_[0-9a-fA-F]{64}$")


def is_lightwell_platform_package(name: str) -> bool:
    """Return True for Lightwell platform optional packages (no CycloneDX).

    Matches the factory convention used by ``generate-npm-cdx``: CDX subjects
    are main packages only (``manifest.name``); ``@lightwell/*`` platform
    tarballs ship SPDX for artifact identity and are not CDX subjects.
    """
    return name.startswith(_LIGHTWELL_PLATFORM_SCOPE)


_LABEL_OCI_REGISTRY_BASE = "lw.oci_registry_base"
_LABEL_SBOM_OCI_DIGEST = "lw.sbom_oci_digest"
_LABEL_SBOM_ARTIFACT_TYPE = "lw.sbom_artifact_type"
_LABEL_SBOM_ATTESTATION_OCI_DIGEST = "lw.sbom_attestation_oci_digest"
_LABEL_SBOM_ATTESTATION_PREDICATE_TYPE = "lw.sbom_attestation_predicate_type"


def sbom_oci_tag(name: str, version: str) -> str:
    """Build the mutable OCI tag for a package's CycloneDX SBOM artifact."""
    return oci_package_tag(name, version, "sbom")


def sbom_attestation_oci_tag(name: str, version: str) -> str:
    """Build the mutable OCI tag for a package's SBOM DSSE attestation."""
    return oci_package_tag(name, version, "sbom-att")


def expected_purl_base(name: str, version: str) -> str:
    """Return the Package URL base (no qualifiers) for identity matching.

    Matches npm-builder ``npm_sbom_purl`` / bash ``expected_purl_base``:
    scoped names encode the leading ``@`` as ``%40``.
    """
    if name.startswith("@") and "/" in name:
        return f"pkg:npm/%40{name[1:]}@{version}"
    return f"pkg:npm/{name}@{version}"


def normalize_digest(digest: str) -> str:
    """Normalize an OCI digest to lowercase ``sha256:<64 hex>``.

    Port of ``npm-common.sh``'s ``normalize_digest``. Returns ``""`` when
    the input is empty or not a valid sha256 digest.
    """
    value = digest.strip().lower()
    if not value:
        return ""
    if value.startswith("sha256:"):
        hex_part = value[7:]
    elif len(value) == 64 and all(c in "0123456789abcdef" for c in value):
        hex_part = value
    else:
        return ""
    if len(hex_part) != 64 or any(c not in "0123456789abcdef" for c in hex_part):
        return ""
    return f"sha256:{hex_part}"


def normalize_repository_url(url: str) -> str:
    """Strip trailing slashes for stable repository_url comparisons."""
    return url.rstrip("/")


def digest_dir_name(digest: str) -> str:
    """Map ``sha256:dead…`` to ``sha256_dead…`` (extract directory name)."""
    return digest.replace(":", "_").replace("/", "_")


def image_for_tarball(tgz_path: Path, images: list[str]) -> str | None:
    """Resolve the snapshot image for a tarball via its ``sha256_*`` parent.

    Walks ancestors of ``tgz_path`` looking for a ``sha256_<hex>`` directory
    and matches that digest against ``images`` (digest-pinned refs). Returns
    ``None`` when no digest directory is found or no image matches.
    """
    current = tgz_path.parent
    while current not in (current.parent, Path("/"), Path(".")):
        base = current.name
        if _DIGEST_DIR_RE.fullmatch(base):
            want = f"sha256:{base[len('sha256_') :]}".lower()
            for image in images:
                img_digest = image.rsplit("@", 1)[-1].lower()
                if img_digest == want:
                    return image
            return None
        current = current.parent
    return None


def load_images_txt(images_txt: Path) -> list[str]:
    """Read non-empty image refs from ``images.txt``."""
    if not images_txt.is_file() or images_txt.stat().st_size == 0:
        return []
    return [
        line.strip()
        for line in images_txt.read_text().splitlines()
        if line.strip()
    ]


def purl_repository_url(purl: str) -> str | None:
    """Return the decoded ``repository_url`` qualifier from a Package URL."""
    if "?" not in purl:
        return None
    query = purl.split("?", 1)[1]
    for part in query.split("&"):
        if "=" not in part:
            continue
        key, _, value = part.partition("=")
        if key == "repository_url":
            return unquote(value)
    return None


def _cdx_subject(data: object) -> dict | None:
    """Return ``components[0]`` when it is a dict; else None.

    Lightwell npm CycloneDX SBOMs put the subject in ``components[0]`` (PNC
    shape). ``metadata.component`` is not used — repeating the subject there
    would say the package contains itself.
    """
    if not isinstance(data, dict):
        return None
    components = data.get("components")
    if not isinstance(components, list) or not components:
        return None
    component = components[0]
    return component if isinstance(component, dict) else None


def cdx_identity_matches(
    doc: Path, *, name: str, version: str, max_bytes: int = MAX_SBOM_BYTES
) -> bool:
    """Return True when the CycloneDX doc matches name/version/purl base."""
    try:
        size = doc.stat().st_size
    except OSError:
        return False
    if size == 0 or size > max_bytes:
        return False
    try:
        data = json.loads(doc.read_text())
    except (OSError, json.JSONDecodeError):
        return False
    if not isinstance(data, dict):
        return False
    if data.get("bomFormat") != "CycloneDX":
        return False
    component = _cdx_subject(data)
    if component is None:
        return False
    if component.get("name") != name or component.get("version") != version:
        return False
    purl = component.get("purl") or ""
    if not isinstance(purl, str):
        return False
    base = purl.split("?", 1)[0]
    return base == expected_purl_base(name, version)


def cdx_repository_url_matches(doc: Path, repository_url: str) -> bool:
    """Return True when the purl ``repository_url`` qualifier matches exactly.

    Parses the qualifier (not a substring match) and compares URI-decoded
    values with trailing slashes normalized. Callers must pass a non-empty
    ``repository_url``.
    """
    try:
        data = json.loads(doc.read_text())
    except (OSError, json.JSONDecodeError):
        return False
    component = _cdx_subject(data)
    purl = component.get("purl") or "" if component is not None else ""
    if not isinstance(purl, str):
        return False
    got = purl_repository_url(purl)
    if got is None:
        return False
    return normalize_repository_url(got) == normalize_repository_url(
        repository_url
    )


def referrer_rows_from_discover_json(data: object) -> list[dict]:
    """Parse oras discover JSON into referrer rows (SBOM-local).

    Prefers ``referrers`` (newer oras); falls back to ``manifests`` (oras
    1.2). Missing both keys fails closed — scoped to SBOM so shared
    ``oci.discover`` stays referrers-only for other callers.
    """
    if not isinstance(data, dict):
        raise click.ClickException(
            "oras discover JSON missing referrers/manifests array"
        )
    if "referrers" in data:
        rows = data["referrers"]
    elif "manifests" in data:
        rows = data["manifests"]
    else:
        raise click.ClickException(
            "oras discover JSON missing referrers/manifests array"
        )
    if rows is None:
        return []
    if not isinstance(rows, list):
        raise click.ClickException(
            "oras discover JSON referrers/manifests is not an array"
        )
    return [row for row in rows if isinstance(row, dict)]


def snapshot_auth_file(image: str) -> Path | None:
    """Write a temp registry auth file via ``select-oci-auth`` (bash parity).

    Returns ``None`` when select-oci-auth returns no credentials (with a
    warning). Raises when the helper is missing or fails.
    """
    if shutil.which("select-oci-auth") is None:
        raise click.ClickException("select-oci-auth not found on PATH")
    result = subprocess.run(
        ["select-oci-auth", image],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise click.ClickException(
            f"select-oci-auth failed for {image}: {result.stderr.strip()}"
        )
    try:
        auth_json = json.loads(result.stdout)
    except json.JSONDecodeError as e:
        raise click.ClickException(
            f"select-oci-auth returned invalid JSON for {image}: {e}"
        ) from e
    auths = auth_json.get("auths") if isinstance(auth_json, dict) else None
    if not isinstance(auths, dict) or len(auths) == 0:
        click.echo(
            f"WARNING: select-oci-auth returned no credentials for {image}; "
            "discover/pull may fail",
            err=True,
        )
        return None
    fd, auth_path = tempfile.mkstemp(
        prefix="slan-cuan-sbom-auth-", suffix=".json"
    )
    os.close(fd)
    dest = Path(auth_path)
    dest.write_text(json.dumps(auth_json))
    return dest


def _discover_cache_key(image: str) -> str:
    digest = image.rsplit("@", 1)[-1] if "@" in image else image
    return digest_dir_name(digest)


def _discover_referrers(
    image: str,
    *,
    artifact_type: str,
    cache_dir: Path,
    verbose: bool,
) -> list[dict]:
    """Discover CycloneDX referrers via oras + select-oci-auth (SBOM-local)."""
    dest = cache_dir / "discover" / f"{_discover_cache_key(image)}.json"
    if dest.is_file():
        data = safe_json_load(
            dest.read_text(),
            parse_err_msg="Invalid JSON in cached discover response",
            raise_type=click.ClickException,
        )
        return referrer_rows_from_discover_json(data)

    dest.parent.mkdir(parents=True, exist_ok=True)
    auth_file = snapshot_auth_file(image)
    cmd = [
        "oras",
        "discover",
        image,
        "--artifact-type",
        artifact_type,
        "--format",
        "json",
    ]
    if auth_file is not None:
        cmd.extend(["--registry-config", str(auth_file)])
    if verbose:
        click.echo(f"Running: {' '.join(cmd)}")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    finally:
        if auth_file is not None:
            auth_file.unlink(missing_ok=True)

    if result.returncode != 0:
        dest.unlink(missing_ok=True)
        raise click.ClickException(
            f"oras discover failed for {image}: {result.stderr.strip()}"
        )

    data = safe_json_load(
        result.stdout,
        parse_err_msg="Invalid JSON in discover response",
        raise_type=click.ClickException,
    )
    rows = referrer_rows_from_discover_json(data)
    dest.write_text(result.stdout)
    return rows


def _pull_referrer(
    image: str,
    *,
    reference: str,
    digest: str,
    cache_dir: Path,
    verbose: bool,
) -> Path:
    """Pull a referrer artifact into ``cache_dir/pull/<digest_dir>``."""
    dest = cache_dir / "pull" / digest_dir_name(digest)
    if dest.is_dir():
        return dest
    dest.mkdir(parents=True, exist_ok=True)
    repo = image.rsplit("@", 1)[0]
    pull_ref = reference or f"{repo}@{digest}"
    auth_file = snapshot_auth_file(image)
    try:
        oci.pull(
            parse_image_ref(pull_ref),
            dest,
            auth_file=auth_file,
            verbose=verbose,
        )
    except Exception:
        for child in list(dest.iterdir()):
            if child.is_file():
                child.unlink()
        dest.rmdir()
        raise
    finally:
        if auth_file is not None:
            auth_file.unlink(missing_ok=True)
    return dest


def find_matching_sbom(
    tgz_path: Path,
    *,
    name: str,
    version: str,
    images_txt: Path,
    cache_dir: Path,
    repository_url: str,
    artifact_type: str = DEFAULT_SBOM_ARTIFACT_TYPE,
    verbose: bool = False,
) -> Path:
    """Locate the single CycloneDX document matching ``name@version``.

    A matching referrer and ``repository_url`` qualifier match are required.
    Raises on missing images.txt, no match, bad discover shape, pull failure,
    repository_url mismatch, or multiple matches.
    """
    images = load_images_txt(images_txt)
    if not images:
        raise click.ClickException(
            f"no snapshot image list for {name}@{version} "
            "(CycloneDX SBOM required)"
        )

    preferred = image_for_tarball(tgz_path, images)
    search_images = [preferred] if preferred else images

    matched: Path | None = None
    seen_hashes: set[str] = set()

    for image in search_images:
        rows = _discover_referrers(
            image,
            artifact_type=artifact_type,
            cache_dir=cache_dir,
            verbose=verbose,
        )

        for row in rows:
            reference = str(row.get("reference") or "")
            digest = str(row.get("digest") or "")
            row_type = str(row.get("artifactType") or "")
            if row_type and row_type != artifact_type:
                continue
            if not digest and "@" in reference:
                digest = reference.rsplit("@", 1)[-1]
            digest = normalize_digest(digest)
            if not digest or not digest.startswith("sha256:"):
                raise click.ClickException(
                    f"CycloneDX referrer on {image} has no sha256 digest"
                )
            try:
                pull_dir = _pull_referrer(
                    image,
                    reference=reference,
                    digest=digest,
                    cache_dir=cache_dir,
                    verbose=verbose,
                )
            except oci.OrasError as e:
                raise click.ClickException(
                    f"oras pull failed for {reference or digest}: {e.message}"
                ) from e

            for doc in sorted(p for p in pull_dir.rglob("*") if p.is_file()):
                if not cdx_identity_matches(doc, name=name, version=version):
                    continue
                if not cdx_repository_url_matches(doc, repository_url):
                    raise click.ClickException(
                        f"CycloneDX SBOM for {name}@{version} has "
                        f"repository_url mismatch (want {repository_url})"
                    )
                digest_hex = hashlib.sha256(doc.read_bytes()).hexdigest()
                if digest_hex in seen_hashes:
                    continue
                seen_hashes.add(digest_hex)
                if matched is not None:
                    raise click.ClickException(
                        f"multiple CycloneDX SBOMs match {name}@{version}"
                    )
                matched = doc

    if matched is None:
        raise click.ClickException(
            f"no CycloneDX referrer for {name}@{version} (SBOM required)"
        )
    return matched


def publish_sbom(
    client: PulpNpmClient,
    tgz_path: Path,
    content_href: str,
    *,
    name: str,
    version: str,
    sbom_image_prefix: str,
    images_txt: Path,
    cosign_key_path: Path | None,
    cosign_secret_dir: Path,
    predicate_type: str,
    build_type: str,
    builder_id: str,
    release_time: str | None = None,
    repository_url: str,
    cache_dir: Path | None = None,
    artifact_type: str = DEFAULT_SBOM_ARTIFACT_TYPE,
    attestation_artifact_type: str = DEFAULT_SBOM_ATTESTATION_ARTIFACT_TYPE,
    auth_file: Path | None = None,
    verbose: bool = False,
) -> str:
    """Discover, sign, push, and label a CycloneDX SBOM for one package.

    A matching CycloneDX referrer is required (fail closed).
    ``repository_url`` is required and must match the purl qualifier exactly.
    ``auth_file`` is the oras ``--registry-config`` used for SBOM and
    SBOM-attestation pushes (same as package attestation publish).

    Returns:
        The normalized ``sha256:...`` digest of the pushed CycloneDX OCI.

    """
    if not repository_url.strip():
        raise click.ClickException(
            "--sbom-repository-url is required for CycloneDX SBOM publish"
        )

    own_cache = cache_dir is None
    if cache_dir is None:
        cache_dir = Path(tempfile.mkdtemp(prefix="slan-cuan-npm-sbom-"))

    try:
        matched = find_matching_sbom(
            tgz_path,
            name=name,
            version=version,
            images_txt=images_txt,
            cache_dir=cache_dir,
            repository_url=repository_url.strip(),
            artifact_type=artifact_type,
            verbose=verbose,
        )

        registry_base = normalize_oci_registry_base(sbom_image_prefix)
        image_ref = f"{registry_base}:{sbom_oci_tag(name, version)}"
        att_image_ref = (
            f"{registry_base}:{sbom_attestation_oci_tag(name, version)}"
        )

        sbom_att_path = matched.with_name(matched.name + ".att")
        click.echo(f"Signing CycloneDX SBOM with cosign ({matched})")
        signed = sign_blob(
            matched,
            sbom_att_path,
            predicate_type=predicate_type,
            build_type=build_type,
            builder_id=builder_id,
            cosign_key_path=cosign_key_path,
            cosign_secret_dir=cosign_secret_dir,
            release_time=release_time,
            require_signing=True,
        )
        if signed is None:
            raise click.ClickException(
                f"no cosign signing material for SBOM {matched}"
            )
        click.echo(f"Created DSSE SBOM attestation: {sbom_att_path}")

        click.echo(f"Pushing SBOM OCI {image_ref} ({matched.name})")
        digest = oci.push(
            matched,
            image_ref,
            artifact_type=artifact_type,
            media_type=DEFAULT_SBOM_MEDIA_TYPE,
            annotations={
                "org.opencontainers.image.title": "npm-package-sbom",
                "dev.lightwell.npm.name": name,
                "dev.lightwell.npm.version": version,
            },
            auth_file=auth_file,
            verbose=verbose,
        )
        click.echo(f"  SBOM digest: {digest}")

        click.echo(
            f"Pushing SBOM attestation OCI {att_image_ref} ({sbom_att_path.name})"
        )
        att_digest = oci.push(
            sbom_att_path,
            att_image_ref,
            artifact_type=attestation_artifact_type,
            annotations={
                "org.opencontainers.image.title": (
                    "npm-package-sbom-attestation"
                ),
                "dev.lightwell.npm.name": name,
                "dev.lightwell.npm.version": version,
            },
            auth_file=auth_file,
            verbose=verbose,
        )
        click.echo(f"  SBOM attestation digest: {att_digest}")

        try:
            existing = client.get_labels(content_href)
            client.set_labels(
                content_href,
                expand_for_write(
                    {
                        _LABEL_OCI_REGISTRY_BASE: registry_base,
                        _LABEL_SBOM_OCI_DIGEST: digest,
                        _LABEL_SBOM_ARTIFACT_TYPE: artifact_type,
                        _LABEL_SBOM_ATTESTATION_OCI_DIGEST: att_digest,
                        _LABEL_SBOM_ATTESTATION_PREDICATE_TYPE: predicate_type,
                    },
                    existing_labels=existing,
                ),
            )
        except PulpError as exc:
            if exc.status_code == 404:
                raise click.ClickException(
                    f"content unit {content_href} vanished before SBOM "
                    f"labels (digest {digest}) could be written"
                ) from exc
            raise

        click.echo(
            f"Published SBOM for {name}@{version} -> "
            f"{registry_base}@{digest} (attestation {att_digest})"
        )
        return digest
    finally:
        if own_cache:
            shutil.rmtree(cache_dir, ignore_errors=True)
