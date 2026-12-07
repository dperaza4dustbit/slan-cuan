"""Tests for slan_cuan/python/publish.py — python-validated orphan→associate."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import Mock, patch

from click.testing import CliRunner

from slan_cuan.models import GlobalContext
from slan_cuan.python.publish import PythonBuildOutput, publish


def _ctx(**overrides: object) -> GlobalContext:
    base: dict[str, object] = {
        "verbose": False,
        "dry_run": False,
        "ca_cert": None,
        "tekton_results_dir": None,
    }
    base.update(overrides)  # type: ignore[arg-type]
    return GlobalContext(**base)  # type: ignore[arg-type]


def test_missing_required(tmp_path: Path) -> None:
    """Missing required flags exits non-zero."""
    runner = CliRunner()
    result = runner.invoke(publish, [], obj=_ctx())
    assert result.exit_code != 0
    assert (
        "Missing option" in result.output or "required" in result.output.lower()
    )


def test_dry_run_no_upload(tmp_path: Path) -> None:
    """Dry-run discovers but does not call pulp CLI."""
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    (files_dir / "pkg-1.0-py3-none-any.whl").write_text("wheel")
    runner = CliRunner()
    result = runner.invoke(
        publish,
        [
            "--pulp-url",
            "https://pulp.example.com",
            "--pulp-python-repository",
            "my-py-repo",
            "--files-dir",
            str(files_dir),
        ],
        obj=_ctx(dry_run=True),
    )
    assert result.exit_code == 0, result.output
    assert "dry-run" in result.output.lower()
    assert "Distribution: my-py-repo" in result.output


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_happy_path_single_artifact(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path
) -> None:
    """Single wheel uploads as orphan then one modify."""
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    whl = files_dir / "pkg-1.0-py3-none-any.whl"
    whl.write_text("wheel-bytes")
    mock_up.return_value = "/pulp/api/v3/content/python/packages/1/"
    mock_mod.return_value = {"repository_version": "2"}
    runner = CliRunner()
    result = runner.invoke(
        publish,
        [
            "--pulp-url",
            "https://pulp.example.com",
            "--pulp-python-repository",
            "my-py-repo",
            "--files-dir",
            str(files_dir),
        ],
        obj=_ctx(),
    )
    assert result.exit_code == 0, result.output
    assert "Artifacts uploaded: 1" in result.output
    assert (files_dir / "publish-result.json").is_file()
    mock_mod.assert_called_once()
    assert mock_mod.call_args[0][0] == "my-py-repo"
    hrefs = mock_mod.call_args[0][1]
    assert "/pulp/api/v3/content/python/packages/1/" in hrefs


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_missing_file_skipped(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path
) -> None:
    """Missing file after discovery is WARN+skip, modify not called."""
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    whl = files_dir / "pkg-1.0-py3-none-any.whl"
    whl.write_text("x")
    build = PythonBuildOutput.from_files_dir(files_dir)
    assert len(build.artifacts) == 1
    # Delete underlying file after discovery to hit the missing-file branch
    whl.unlink()
    from slan_cuan.pulp.models import PulpConfig
    from slan_cuan.python.publish import _upload_to_pulp_via_cli

    config = PulpConfig(
        base_url="https://pulp.example.com",
        verify_ssl=True,
        domain="lightwell",
        auth_type="tbr",
        username="u",
        password="p",
    )
    ctx = _ctx()
    mock_up.return_value = "/pulp/api/v3/content/python/packages/1/"
    mock_mod.return_value = {}
    result, uploaded, skipped = _upload_to_pulp_via_cli(
        ctx,
        config,
        build,
        "https://pulp.example.com",
        "my-py-repo",
        {"source_image": "unknown"},
        1,
    )
    assert uploaded == 0
    assert skipped == 1
    mock_up.assert_not_called()
    mock_mod.assert_not_called()
    assert "skipping missing" in result.to_json().lower() or skipped == 1


def test_chains_provenance_skipped(tmp_path: Path) -> None:
    """chains-provenance/ is not an artifact."""
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    (files_dir / "chains-provenance").mkdir()
    (files_dir / "chains-provenance" / "att.json").write_text("{}")
    (files_dir / "pkg-1.0-py3-none-any.whl").write_text("wheel")
    build = PythonBuildOutput.from_files_dir(files_dir)
    assert len(build.artifacts) == 1
    assert build.artifacts[0].relative_path == "pkg-1.0-py3-none-any.whl"


def test_verbose_lists_artifacts(tmp_path: Path) -> None:
    """Verbose prints discovered artifacts."""
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    (files_dir / "pkg-1.0-py3-none-any.whl").write_text("wheel")
    runner = CliRunner()
    result = runner.invoke(
        publish,
        [
            "--pulp-url",
            "https://pulp.example.com",
            "--pulp-python-repository",
            "my-py-repo",
            "--files-dir",
            str(files_dir),
        ],
        obj=_ctx(verbose=True, dry_run=True),
    )
    assert result.exit_code == 0, result.output
    assert "Discovered" in result.output or "Artifacts:" in result.output
