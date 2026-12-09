"""Tests for slan_cuan/python/publish.py — python-validated orphan→associate."""

from __future__ import annotations

import hashlib
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
from click.testing import CliRunner, Result

from slan_cuan.models import GlobalContext
from slan_cuan.pulp.models import (
    ModifyResult,
    PythonContentRow,
    PythonRepositoryState,
)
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


class FakePythonClient:
    """In-memory stand-in for ``PulpPythonClient`` (one repository).

    ``units`` maps filename -> list of (pulp_href, sha256) held by the
    repository's latest version. ``stage`` records an orphan upload and
    ``associate`` adds staged orphans, mimicking upload + modify.
    """

    def __init__(
        self, units: dict[str, list[tuple[str, str]]] | None = None
    ) -> None:
        """Start with the given repository content."""
        self.units = {k: list(v) for k, v in (units or {}).items()}
        self.staged: dict[str, tuple[str, str]] = {}
        self.modify_calls: list[tuple[str, list[str], list[str]]] = []

    def __enter__(self) -> FakePythonClient:
        """Enter the context manager."""
        return self

    def __exit__(self, *exc: object) -> None:
        """Exit the context manager."""
        return None

    def get_repository(self, name: str) -> PythonRepositoryState:
        """Return a fixed repository state."""
        return PythonRepositoryState(
            pulp_href="/repos/py/1/",
            latest_version_href="/repos/py/1/versions/1/",
        )

    def find_by_filename(
        self, filename: str, repository_version_href: str
    ) -> list[PythonContentRow]:
        """Return units held by the fake repository."""
        return [
            PythonContentRow(h, filename, sha)
            for h, sha in self.units.get(filename, [])
        ]

    # --- helpers for the mocked hosted-pulp CLI calls ---
    def stage(
        self,
        file_path: Path,
        config: object = None,
        sha256: str | None = None,
        **_: object,
    ) -> str:
        """Record an orphan upload and return its href."""
        href = f"/content/new/{file_path.name}/"
        digest = sha256 or hashlib.sha256(file_path.read_bytes()).hexdigest()
        self.staged[href] = (file_path.name, digest)
        return href

    def associate(
        self, repo: str, hrefs: list[str], config: object, **_: object
    ) -> dict[str, object]:
        """Mimic the CLI add-only modify."""
        self.modify_calls.append((repo, list(hrefs), []))
        for href in hrefs:
            name, digest = self.staged[href]
            self.units.setdefault(name, []).append((href, digest))
        return {"repository_version": "2"}

    def modify_repository(
        self,
        repository_href: str,
        content_unit_hrefs: list[str],
        *,
        remove_content_unit_hrefs: list[str] | None = None,
    ) -> ModifyResult:
        """Mimic the REST add + remove modify."""
        remove = list(remove_content_unit_hrefs or [])
        self.modify_calls.append(
            (repository_href, list(content_unit_hrefs), remove)
        )
        for name in list(self.units):
            self.units[name] = [u for u in self.units[name] if u[0] not in remove]
        for href in content_unit_hrefs:
            name, digest = self.staged[href]
            self.units.setdefault(name, []).append((href, digest))
        return ModifyResult(
            "/tasks/1/", "completed", "/versions/2/", len(content_unit_hrefs)
        )


@pytest.fixture
def fake_pulp() -> FakePythonClient:
    """Patch ``PulpPythonClient`` with an empty in-memory repository."""
    fake = FakePythonClient()
    with patch("slan_cuan.python.publish.PulpPythonClient", return_value=fake):
        yield fake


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
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """Single wheel uploads as orphan then one modify."""
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    whl = files_dir / "pkg-1.0-py3-none-any.whl"
    whl.write_text("wheel-bytes")
    mock_up.side_effect = fake_pulp.stage
    mock_mod.side_effect = fake_pulp.associate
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
    assert "/content/new/pkg-1.0-py3-none-any.whl/" in hrefs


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
    # With allow_empty, all-missing still returns zero-upload result
    result, uploaded, skipped = _upload_to_pulp_via_cli(
        ctx,
        config,
        build,
        "https://pulp.example.com",
        "my-py-repo",
        {"source_image": "unknown"},
        1,
        allow_empty=True,
    )
    assert uploaded == 0
    assert skipped == 1
    mock_up.assert_not_called()
    mock_mod.assert_not_called()
    # Without allow_empty, same all-missing should fail closed
    with pytest.raises(Exception, match="No Python distributions found"):
        _upload_to_pulp_via_cli(
            ctx,
            config,
            build,
            "https://pulp.example.com",
            "my-py-repo",
            {"source_image": "unknown"},
            1,
        )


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


def test_checksum_failure_raises(tmp_path: Path) -> None:
    """Unreadable distribution fails closed (no partial publish)."""
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    whl = files_dir / "pkg-1.0-py3-none-any.whl"
    whl.write_text("wheel")
    # Make checksum fail
    with patch(
        "slan_cuan.python.publish.compute_checksum",
        side_effect=OSError("read error"),
    ):
        with pytest.raises(Exception) as exc:
            PythonBuildOutput.from_files_dir(files_dir)
        assert "Failed to checksum" in str(exc.value)


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_503_fails_and_no_modify(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """503 from upload fails the publish and never calls modify."""
    from slan_cuan.pulp.exceptions import PulpError
    from slan_cuan.pulp.models import PulpConfig
    from slan_cuan.python.publish import _upload_to_pulp_via_cli

    files_dir = tmp_path / "files"
    files_dir.mkdir()
    (files_dir / "pkg-1.0-py3-none-any.whl").write_text("x")
    build = PythonBuildOutput.from_files_dir(files_dir)
    config = PulpConfig(
        base_url="https://pulp.example.com",
        verify_ssl=True,
        domain="lightwell",
        auth_type="tbr",
        username="u",
        password="p",
    )
    mock_up.side_effect = PulpError("503", status_code=503, response_body="")
    with pytest.raises(Exception, match="503"):
        _upload_to_pulp_via_cli(
            _ctx(),
            config,
            build,
            "https://pulp.example.com",
            "my-py-repo",
            {"source_image": "unknown"},
            1,
        )
    mock_mod.assert_not_called()


def test_empty_fails_without_allow_empty(tmp_path: Path) -> None:
    """Empty files_dir fails unless --allow-empty is passed."""
    files_dir = tmp_path / "files"
    files_dir.mkdir()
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
    assert result.exit_code != 0
    assert "No Python distributions found" in result.output
    # With --allow-empty it succeeds
    result2 = runner.invoke(
        publish,
        [
            "--pulp-url",
            "https://pulp.example.com",
            "--pulp-python-repository",
            "my-py-repo",
            "--files-dir",
            str(files_dir),
            "--allow-empty",
        ],
        obj=_ctx(),
    )
    assert result2.exit_code == 0, result2.output


def test_env_var_fallback(tmp_path: Path) -> None:
    """Pulp URL can be provided via SLAN_CUAN env var."""
    import os

    files_dir = tmp_path / "files"
    files_dir.mkdir()
    (files_dir / "pkg-1.0-py3-none-any.whl").write_text("wheel")
    runner = CliRunner()
    env = {
        "SLAN_CUAN_PYTHON_PUBLISH_PULP_URL": "https://pulp.example.com",
        "SLAN_CUAN_PYTHON_PUBLISH_PULP_PYTHON_REPOSITORY": "my-py-repo",
        "SLAN_CUAN_PYTHON_PUBLISH_FILES_DIR": str(files_dir),
    }
    with patch.dict(os.environ, env, clear=False):
        result = runner.invoke(publish, [], obj=_ctx(dry_run=True))
        assert result.exit_code == 0, result.output
        assert "Distribution: my-py-repo" in result.output


# --- same filename, content compared by sha256 (LWLP-6439) -------------------

_BASE_ARGS = [
    "--pulp-url",
    "https://pulp.example.com",
    "--pulp-python-repository",
    "my-py-repo",
]
_WHL = "pkg-1.0-py3-none-any.whl"


def _sha(data: bytes) -> str:
    """Return the sha256 hex digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def _publish(
    files_dir: Path, *extra: str, env: dict[str, str] | None = None
) -> Result:
    """Invoke ``publish`` against ``files_dir``."""
    return CliRunner().invoke(
        publish,
        [*_BASE_ARGS, "--files-dir", str(files_dir), *extra],
        obj=_ctx(),
        env=env,
    )


def _one_wheel(tmp_path: Path, data: bytes = b"new build") -> Path:
    """Create a files dir holding one wheel with the given bytes."""
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    (files_dir / _WHL).write_bytes(data)
    return files_dir


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_identical_existing_content_is_skipped(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """Same filename and sha256: nothing uploaded, publish succeeds."""
    fake_pulp.units[_WHL] = [("/content/old/", _sha(b"new build"))]
    result = _publish(_one_wheel(tmp_path))
    assert result.exit_code == 0, result.output
    assert "identical content already in Pulp" in result.output
    assert "Artifacts uploaded: 0" in result.output
    assert "Artifacts skipped: 1" in result.output
    mock_up.assert_not_called()
    mock_mod.assert_not_called()
    assert fake_pulp.modify_calls == []


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_different_content_fails_before_any_upload(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """The reported bug: a rebuild with new bytes must not pass silently."""
    fake_pulp.units[_WHL] = [("/content/old/", _sha(b"stale build"))]
    files_dir = _one_wheel(tmp_path)
    (files_dir / "other-2.0-py3-none-any.whl").write_bytes(b"fresh")
    result = _publish(files_dir)
    assert result.exit_code != 0
    out = result.output
    assert "DIFFERENT content" in out
    assert _sha(b"new build") in out and _sha(b"stale build") in out
    assert "--allow-content-replace is not set" in out
    assert _WHL in out
    # Fail-fast: even the unrelated new file was not uploaded.
    mock_up.assert_not_called()
    mock_mod.assert_not_called()
    assert not (files_dir / "publish-result.json").exists()


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_allow_content_replace_swaps_the_stale_unit_atomically(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """Replace adds the new unit and removes the old in one modify."""
    fake_pulp.units[_WHL] = [("/content/old/", _sha(b"stale build"))]
    mock_up.side_effect = fake_pulp.stage
    files_dir = _one_wheel(tmp_path)
    result = _publish(files_dir, "--allow-content-replace")
    assert result.exit_code == 0, result.output
    assert "Replacing 1 stale content unit(s)" in result.output
    mock_mod.assert_not_called()  # CLI add-only path is not used
    ((repo_href, added, removed),) = fake_pulp.modify_calls
    assert repo_href == "/repos/py/1/"
    assert added == [f"/content/new/{_WHL}/"]
    assert removed == ["/content/old/"]
    assert [sha for _, sha in fake_pulp.units[_WHL]] == [_sha(b"new build")]


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_allow_content_replace_from_env(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """The flag is available as SLAN_CUAN_PYTHON_PUBLISH_ALLOW_CONTENT_REPLACE."""
    fake_pulp.units[_WHL] = [("/content/old/", _sha(b"stale build"))]
    mock_up.side_effect = fake_pulp.stage
    result = _publish(
        _one_wheel(tmp_path),
        env={"SLAN_CUAN_PYTHON_PUBLISH_ALLOW_CONTENT_REPLACE": "true"},
    )
    assert result.exit_code == 0, result.output
    assert fake_pulp.modify_calls[0][2] == ["/content/old/"]


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_only_new_files_are_uploaded_alongside_identical_ones(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """Mixed set: the identical wheel is skipped, the new one is published."""
    fake_pulp.units[_WHL] = [("/content/old/", _sha(b"same"))]
    mock_up.side_effect = fake_pulp.stage
    mock_mod.side_effect = fake_pulp.associate
    files_dir = _one_wheel(tmp_path, b"same")
    (files_dir / "other-2.0-py3-none-any.whl").write_bytes(b"fresh")
    result = _publish(files_dir)
    assert result.exit_code == 0, result.output
    assert mock_up.call_count == 1
    assert mock_up.call_args[0][0].name == "other-2.0-py3-none-any.whl"
    assert "Artifacts uploaded: 1" in result.output
    assert "Artifacts skipped: 1" in result.output


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_publish_fails_when_pulp_does_not_hold_the_local_bytes(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """A modify that leaves other bytes under the filename is not a success."""
    mock_up.side_effect = fake_pulp.stage

    def wrong_bytes(
        repo: str, hrefs: list[str], config: object, **_: object
    ) -> dict[str, object]:
        """Leave someone else's bytes under the filename."""
        fake_pulp.units[_WHL] = [("/content/other/", _sha(b"someone else"))]
        return {}

    mock_mod.side_effect = wrong_bytes
    files_dir = _one_wheel(tmp_path)
    result = _publish(files_dir)
    assert result.exit_code != 0
    assert "does not hold the local content" in result.output
    assert not (files_dir / "publish-result.json").exists()


@patch("slan_cuan.pulp.cli.modify_python_repository")
@patch("slan_cuan.pulp.cli.upload_python_content")
def test_publish_fails_when_the_upload_never_lands(
    mock_up: Mock, mock_mod: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """An association that adds nothing is detected by the re-read."""
    mock_up.side_effect = fake_pulp.stage
    mock_mod.return_value = {}
    result = _publish(_one_wheel(tmp_path))
    assert result.exit_code != 0
    assert "does not hold the local content" in result.output


@patch("slan_cuan.pulp.cli.upload_python_content")
def test_duplicate_local_filenames_with_different_content_fail(
    mock_up: Mock, tmp_path: Path, fake_pulp: FakePythonClient
) -> None:
    """Two files with one basename but different bytes are ambiguous."""
    files_dir = tmp_path / "files"
    (files_dir / "a").mkdir(parents=True)
    (files_dir / "b").mkdir()
    (files_dir / "a" / _WHL).write_bytes(b"one")
    (files_dir / "b" / _WHL).write_bytes(b"two")
    result = _publish(files_dir)
    assert result.exit_code != 0
    assert "more than once" in result.output
    mock_up.assert_not_called()


def test_dry_run_reports_the_mismatch_policy(tmp_path: Path) -> None:
    """Dry-run states whether a digest mismatch fails or replaces."""
    files_dir = _one_wheel(tmp_path)
    default = CliRunner().invoke(
        publish,
        [*_BASE_ARGS, "--files-dir", str(files_dir)],
        obj=_ctx(dry_run=True),
    )
    replace = CliRunner().invoke(
        publish,
        [*_BASE_ARGS, "--files-dir", str(files_dir), "--allow-content-replace"],
        obj=_ctx(dry_run=True),
    )
    assert "publish fails when sha256 differs" in default.output
    assert "replaced when sha256 differs" in replace.output
