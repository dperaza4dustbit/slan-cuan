"""Python publish via ``hosted-pulp`` orphan → associate.

Uploads Python distributions (wheels/sdists) discovered in ``files_dir``
as orphan content, then associates them to the Python repository in one
``python repository modify --wait``. Mirrors ``java/publish.py`` UX but
is CLI-backed via ``slan_cuan.pulp.cli`` (``PULP_BIN``).

Discovery uses ``slan_cuan.python.pypi.is_distribution_filename`` so
sidecars (``.asc``, ``.sha256`` etc.) are never separate content units.
``chains-provenance/`` and ``PULP_MANIFEST`` are skipped. Attestations
(PEP 740) are deferred — ``--attestations`` wiring is allowed but empty
today.
"""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import click

from slan_cuan.models import PUBLISH_RESULT_FILENAME, GlobalContext, PublishResult
from slan_cuan.pulp.exceptions import PulpError
from slan_cuan.pulp.models import PulpConfig
from slan_cuan.python.pypi import (
    is_distribution_filename,
)
from slan_cuan.snapshot import snapshot_component_images
from slan_cuan.utils import safe_json_load, write_tekton_result
from slan_cuan.utils.checksum import compute_checksum

DEFAULT_UPLOAD_WORKERS = 4


@dataclass(frozen=True)
class PythonArtifact:
    """A single uploadable Python distribution."""

    relative_path: str
    file_path: Path
    sha256: str
    is_distribution: bool


@dataclass(frozen=True)
class PythonBuildOutput:
    """Discovered Python artifacts in a ``files_dir``."""

    files_dir: Path
    artifacts: tuple[PythonArtifact, ...]

    @classmethod
    def from_files_dir(cls, files_dir: Path) -> PythonBuildOutput:
        """Walk ``files_dir`` and collect distribution files.

        Skips ``chains-provenance/`` and ``PULP_MANIFEST``; only
        ``is_distribution_filename`` files become artifacts. ``sha256``
        is computed via ``compute_checksum``. Files are sorted for
        deterministic ordering.

        """
        artifacts: list[PythonArtifact] = []
        if not files_dir.is_dir():
            return cls(files_dir=files_dir, artifacts=())
        for p in sorted(files_dir.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(files_dir)
            # Skip provenance dir and PULP_MANIFEST
            if rel.parts and rel.parts[0] == "chains-provenance":
                continue
            if p.name == "PULP_MANIFEST":
                continue
            # Only distribution-shaped files are uploadable (sidecars handled
            # by is_distribution_filename).
            if not is_distribution_filename(p.name):
                continue
            # Verify the base file isn't a sidecar of a non-distribution?
            # Already covered: is_distribution_filename handles sidecars.
            try:
                sha256 = compute_checksum(p, "sha256")
            except OSError as e:
                click.echo(f"Warning: cannot checksum {rel}: {e}")
                continue
            artifacts.append(
                PythonArtifact(
                    relative_path=str(rel),
                    file_path=p,
                    sha256=sha256,
                    is_distribution=True,
                )
            )
        return cls(files_dir=files_dir, artifacts=tuple(artifacts))


def _pulp_labels_from_snapshot(
    snapshot_path: Path | None,
    files_dir: Path,
) -> dict[str, str]:
    """Build ``pulp_labels`` from snapshot or fallback."""
    labels: dict[str, str] = {}
    if snapshot_path and snapshot_path.is_file():
        try:
            images = snapshot_component_images(snapshot_path)
            if images:
                labels["source_image"] = images[0]
        except Exception:
            pass
        # Also try to pull build_index_digest from filter report if present
        filter_report = files_dir.parent / "filter-report.json"
        if not filter_report.is_file():
            filter_report = files_dir / "filter-report.json"
        if filter_report.is_file():
            data = safe_json_load(filter_report, raise_on_err=False)
            if isinstance(data, dict):
                digest = data.get("consumed_build_index_digest") or data.get(
                    "build_index_digest"
                )
                if isinstance(digest, str) and digest:
                    labels["build_index_digest"] = digest
    if "source_image" not in labels:
        labels["source_image"] = "unknown"
    return labels


def _print_dry_run(
    *,
    pulp_url: str,
    pulp_python_repository: str,
    pulp_domain: str | None,
    artifacts: tuple[PythonArtifact, ...],
    upload_workers: int,
    pulp_labels: dict[str, str],
) -> None:
    """Echo what a dry-run would do."""
    click.echo(f"Distribution: {pulp_python_repository}")
    click.echo(f"Pulp URL: {pulp_url}")
    if pulp_domain:
        click.echo(f"Pulp domain: {pulp_domain}")
    click.echo(f"Artifacts: {len(artifacts)}")
    click.echo(f"Upload workers: {upload_workers}")
    for a in artifacts:
        click.echo(f"  {a.relative_path}")
    click.echo(
        f"\ndry-run: would upload {len(artifacts)} artifact(s) to {pulp_url}"
    )
    if artifacts:
        click.echo(f"Would associate to repository: {pulp_python_repository}")
        for a in artifacts:
            click.echo(
                f"  hosted-pulp --dry-run python content upload"
                f" --file {a.file_path} --sha256 {a.sha256}"
                f" --pulp-labels '{json.dumps(pulp_labels)}'"
            )
        hrefs = ", ".join(
            f"/pulp/api/v3/content/python/packages/{a.relative_path}/"
            for a in artifacts[:2]
        )
        if hrefs:
            click.echo(
                "  hosted-pulp --dry-run python repository modify"
                f" --name {pulp_python_repository}"
                " --add-content-units <hrefs> --wait"
            )


def _upload_to_pulp_via_cli(
    ctx: GlobalContext,
    config: PulpConfig,
    build: PythonBuildOutput,
    pulp_url: str,
    pulp_python_repository: str,
    pulp_labels: dict[str, str],
    upload_workers: int,
    allow_empty: bool = False,
) -> tuple[PublishResult, int, int]:
    """Upload orphans and associate via ``hosted-pulp`` CLI."""
    from slan_cuan.pulp.cli import modify_python_repository, upload_python_content

    uploaded = 0
    skipped = 0
    content_hrefs: list[str] = []

    # Filter out missing files early (warn+skip, like java)
    uploadable: list[PythonArtifact] = []
    for artifact in build.artifacts:
        if not artifact.file_path.exists():
            click.echo(f"Warning: skipping missing: {artifact.relative_path}")
            skipped += 1
        else:
            uploadable.append(artifact)

    if not uploadable:
        if not allow_empty and skipped == 0:
            # No distributions at all — likely an extract-filter regression.
            raise click.ClickException(
                f"No Python distributions found in {build.files_dir}; "
                f"refusing to publish empty set (use --allow-empty to allow)"
            )
        # Only missing-file skips or --allow-empty → produce zero-upload result
        publish_result = PublishResult(
            pulp_url=pulp_url,
            distribution=pulp_python_repository,
            artifacts_uploaded=0,
            artifacts_skipped=skipped,
            coordinates=(),
            published_at=datetime.now(timezone.utc).isoformat(),
            repository_version=None,
            content_unit_hrefs=(),
            pulp_labels=pulp_labels,
        )
        return publish_result, uploaded, skipped

    # Upload orphans — optionally parallel
    def _upload_one(artifact: PythonArtifact) -> str:
        if ctx.verbose:
            click.echo(f"Uploading: {artifact.relative_path}")
        href = upload_python_content(
            artifact.file_path,
            config,
            sha256=artifact.sha256,
            pulp_labels=pulp_labels,
            verbose=ctx.verbose,
        )
        if ctx.verbose:
            click.echo(f"  -> {href}")
        return href

    upload_failed = 0
    with ThreadPoolExecutor(max_workers=upload_workers) as executor:
        futures = {executor.submit(_upload_one, a): a for a in uploadable}
        for fut in as_completed(futures):
            artifact = futures[fut]
            try:
                href = fut.result()
            except PulpError as e:
                if e.status_code != 503:
                    raise
                click.echo(
                    f"Warning: Pulp returned recoverable HTTP 503 for"
                    f" {artifact.relative_path}; continuing with the"
                    " publish loop."
                )
                skipped += 1
                upload_failed += 1
                continue
            content_hrefs.append(href)
            uploaded += 1

    if upload_failed > 0:
        raise click.ClickException(
            f"{upload_failed} upload(s) failed with 503; failing publish"
        )

    repository_version = None
    if content_hrefs:
        click.echo(f"Adding {len(content_hrefs)} content unit(s) to repository")
        modify_result = modify_python_repository(
            pulp_python_repository,
            content_hrefs,
            config,
            verbose=ctx.verbose,
        )
        # modify returns task result; extract repository_version if present
        if isinstance(modify_result, dict):
            repository_version = modify_result.get(
                "repository_version"
            ) or modify_result.get("repositoryVersion")
            if repository_version is not None:
                repository_version = str(repository_version)
            if ctx.verbose and repository_version:
                click.echo(f"  -> repository version: {repository_version}")

    publish_result = PublishResult(
        pulp_url=pulp_url,
        distribution=pulp_python_repository,
        artifacts_uploaded=uploaded,
        artifacts_skipped=skipped,
        coordinates=(),
        published_at=datetime.now(timezone.utc).isoformat(),
        repository_version=repository_version,
        content_unit_hrefs=tuple(content_hrefs),
        pulp_labels=pulp_labels,
    )
    return publish_result, uploaded, skipped


@click.command("publish")
@click.option(
    "--pulp-url",
    required=True,
    type=str,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_PULP_URL",
    help="Pulp instance base URL (e.g. https://pulp.example.com).",
)
@click.option(
    "--pulp-python-repository",
    required=True,
    type=str,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_PULP_PYTHON_REPOSITORY",
    help="Pulp Python repository name for artifact upload.",
)
@click.option(
    "--pulp-domain",
    type=str,
    default="lightwell",
    show_default=True,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_PULP_DOMAIN",
    help="Pulp domain for hosted content API (e.g. 'lightwell').",
)
@click.option(
    "--files-dir",
    required=True,
    type=click.Path(path_type=Path),
    envvar="SLAN_CUAN_PYTHON_PUBLISH_FILES_DIR",
    help="Directory with filtered Python distributions (extract-filter output).",
)
@click.option(
    "--snapshot-path",
    type=click.Path(path_type=Path),
    default=None,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_SNAPSHOT_PATH",
    help="Path to snapshot spec JSON (for pulp_labels source_image).",
)
@click.option(
    "--insecure",
    is_flag=True,
    default=False,
    help="Disable TLS certificate verification.",
)
@click.option(
    "--pulp-auth-type",
    type=click.Choice(["tbr", "cert"], case_sensitive=False),
    default="tbr",
    show_default=True,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_PULP_AUTH_TYPE",
    help="Pulp authentication method.",
)
@click.option(
    "--pulp-username",
    type=str,
    default=None,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_PULP_USERNAME",
    help="Username for TBR basic auth.",
)
@click.option(
    "--pulp-password",
    type=str,
    default=None,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_PULP_PASSWORD",
    help="Password for TBR basic auth.",
)
@click.option(
    "--pulp-client-cert",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_PULP_CLIENT_CERT",
    help="Client certificate path for entitlement cert auth.",
)
@click.option(
    "--pulp-client-key",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_PULP_CLIENT_KEY",
    help="Client key path for entitlement cert auth.",
)
@click.option(
    "--upload-workers",
    type=click.IntRange(min=1),
    default=DEFAULT_UPLOAD_WORKERS,
    show_default=True,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_UPLOAD_WORKERS",
    help="Number of concurrent upload threads.",
)
@click.option(
    "--pulp-task-timeout",
    type=click.FloatRange(min=1.0),
    default=2700.0,
    show_default=True,
    envvar="SLAN_CUAN_PYTHON_PUBLISH_PULP_TASK_TIMEOUT",
    help="Maximum time in seconds to wait for Pulp tasks.",
)
@click.option(
    "--allow-empty",
    is_flag=True,
    default=False,
    help="Allow publishing with zero artifacts.",
)
@click.pass_obj
def publish(
    ctx: GlobalContext,
    pulp_url: str,
    pulp_python_repository: str,
    pulp_domain: str | None,
    files_dir: Path,
    snapshot_path: Path | None,
    insecure: bool,
    pulp_auth_type: str,
    pulp_username: str | None,
    pulp_password: str | None,
    pulp_client_cert: Path | None,
    pulp_client_key: Path | None,
    upload_workers: int,
    pulp_task_timeout: float,
    allow_empty: bool,
) -> None:
    """Publish Python distributions to Pulp via hosted-pulp CLI."""
    if ctx.verbose:
        click.echo(f"Pulp URL: {pulp_url}")
        click.echo(f"Distribution: {pulp_python_repository}")
        click.echo(f"Pulp domain: {pulp_domain or 'lightwell'}")
        click.echo(f"Auth type: {pulp_auth_type}")
        click.echo(f"Upload workers: {upload_workers}")
        click.echo(f"Files dir: {files_dir}")

    # Resolve files_dir
    if not files_dir.exists():
        raise click.ClickException(f"Directory does not exist: {files_dir}")
    if not files_dir.is_dir():
        raise click.ClickException(f"Not a directory: {files_dir}")

    # Discover artifacts
    build = PythonBuildOutput.from_files_dir(files_dir)
    if ctx.verbose:
        click.echo(f"Discovered {len(build.artifacts)} Python artifact(s)")
        for a in build.artifacts:
            size = a.file_path.stat().st_size
            click.echo(f"  {a.relative_path} ({size} bytes)")

    pulp_labels = _pulp_labels_from_snapshot(snapshot_path, files_dir)

    # Handle insecure / ca_cert for PulpConfig
    ca_cert = ctx.ca_cert if ctx.ca_cert and ctx.ca_cert.exists() else None
    verify_ssl = not insecure

    config = PulpConfig(
        base_url=pulp_url,
        verify_ssl=verify_ssl,
        ca_cert=ca_cert,
        domain=pulp_domain or "lightwell",
        auth_type=pulp_auth_type.lower(),
        username=pulp_username,
        password=pulp_password,
        client_cert=pulp_client_cert,
        client_key=pulp_client_key,
        task_timeout=pulp_task_timeout,
        verbose=ctx.verbose,
    )

    if ctx.dry_run:
        _print_dry_run(
            pulp_url=pulp_url,
            pulp_python_repository=pulp_python_repository,
            pulp_domain=pulp_domain,
            artifacts=build.artifacts,
            upload_workers=upload_workers,
            pulp_labels=pulp_labels,
        )
        return

    publish_result, uploaded, skipped = _upload_to_pulp_via_cli(
        ctx,
        config,
        build,
        pulp_url,
        pulp_python_repository,
        pulp_labels,
        upload_workers,
        allow_empty=allow_empty,
    )

    # Persist result
    result_path = files_dir / PUBLISH_RESULT_FILENAME
    publish_result.save(result_path)
    click.echo(f"Publish result: {result_path}")

    # Tekton result
    if ctx.tekton_results_dir:
        write_tekton_result(
            ctx.tekton_results_dir, "PULP_LABELS", json.dumps(pulp_labels)
        )
        write_tekton_result(
            ctx.tekton_results_dir,
            "PUBLISH_RESULT_PATH",
            str(result_path),
        )

    click.echo(f"Artifacts uploaded: {uploaded}")
    if skipped:
        click.echo(f"Artifacts skipped: {skipped}")
    if publish_result.repository_version:
        click.echo(f"Repository version: {publish_result.repository_version}")
