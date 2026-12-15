"""Tests for CycloneDX SBOM discover/match/sign/publish."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.parse import quote

import click
import pytest

from slan_cuan.javascript.sbom import (
    DEFAULT_SBOM_ARTIFACT_TYPE,
    cdx_identity_matches,
    cdx_repository_url_matches,
    expected_purl_base,
    find_matching_sbom,
    image_for_tarball,
    is_lightwell_platform_package,
    normalize_digest,
    normalize_repository_url,
    publish_sbom,
    purl_repository_url,
    referrer_rows_from_discover_json,
    sbom_attestation_oci_tag,
    sbom_oci_tag,
    snapshot_auth_file,
)
from slan_cuan.oci import OrasError
from slan_cuan.pulp.exceptions import PulpError

_HEX = "ab" * 32
_DIGEST = f"sha256:{_HEX}"
_IMAGE = f"quay.io/light-factory/pkg@{_DIGEST}"
_REPO_URL = "https://npm.registry.redhat.com"


class TestIsLightwellPlatformPackage:
    """Factory platform packages are SPDX-only (no CycloneDX subject)."""

    def test_platform_scoped_name(self) -> None:
        """``@lightwell/<name>-linux-x64`` is a platform optional package."""
        assert is_lightwell_platform_package("@lightwell/esbuild-linux-x64")

    def test_main_package_not_platform(self) -> None:
        """Community / main product names still require CycloneDX."""
        assert not is_lightwell_platform_package("esbuild")
        assert not is_lightwell_platform_package("@babel/core")


class TestPublishSbomSkipsPlatformPackages:
    """Upload path must not require CycloneDX for ``@lightwell/*`` tarballs."""

    def test_publish_sbom_if_configured_skips_platform(
        self, tmp_path: Path
    ) -> None:
        """Platform packages skip publish_sbom entirely."""
        from slan_cuan.javascript.upload import _publish_sbom_if_configured

        tgz = tmp_path / "@lightwell/esbuild-linux-x64-0.28.1.tgz"
        tgz.parent.mkdir(parents=True, exist_ok=True)
        tgz.write_bytes(b"x")
        client = MagicMock()

        with patch("slan_cuan.javascript.upload.publish_sbom") as mock_publish:
            ok = _publish_sbom_if_configured(
                client,
                tgz,
                "/href/plat/",
                "@lightwell/esbuild-linux-x64",
                "0.28.1",
                sbom_prefix="quay.io/foo/attestations",
                images_txt=tmp_path / "images.txt",
                sbom_cache_dir=tmp_path / "cache",
                sbom_repository_url="https://npm.registry.redhat.com",
                cosign_key_path=None,
                cosign_secret_dir=tmp_path,
                build_type="bt",
                builder_id="bid",
                release_time=None,
                registry_auth_file=None,
                verbose=False,
            )

        assert ok is True
        mock_publish.assert_not_called()


def _cdx_doc(
    path: Path,
    *,
    name: str = "express",
    version: str = "4.22.0",
    repository_url: str | None = None,
) -> Path:
    purl = expected_purl_base(name, version)
    if repository_url:
        purl = f"{purl}?repository_url={quote(repository_url, safe='')}"
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "metadata": {},
                "components": [
                    {
                        "name": name,
                        "version": version,
                        "purl": purl,
                    }
                ],
            }
        )
    )
    return path


def _tgz_under_digest(tmp_path: Path) -> tuple[Path, Path]:
    """Return (images_txt, tgz) with tgz under sha256_* matching _IMAGE."""
    images_txt = tmp_path / "images.txt"
    images_txt.write_text(f"{_IMAGE}\n")
    digest_dir = tmp_path / f"sha256_{_HEX}"
    digest_dir.mkdir()
    tgz = digest_dir / "express-4.22.0.tgz"
    tgz.write_bytes(b"x")
    return images_txt, tgz


class TestHelpers:
    """Pure helper coverage."""

    def test_expected_purl_base_scoped_and_unscoped(self) -> None:
        """Scoped names encode leading @ as %40."""
        assert expected_purl_base("express", "4.22.0") == (
            "pkg:npm/express@4.22.0"
        )
        assert expected_purl_base("@scope/pkg", "1.0.0") == (
            "pkg:npm/%40scope/pkg@1.0.0"
        )

    def test_sbom_oci_tags(self) -> None:
        """SBOM and SBOM-att tags use shared oci_package_tag sanitization."""
        assert sbom_oci_tag("express", "4.22.0") == "express-4.22.0-sbom"
        assert sbom_attestation_oci_tag("@a/b", "1.0.0") == "a--b-1.0.0-sbom-att"

    def test_normalize_digest(self) -> None:
        """Accepts prefixed/bare hex; rejects garbage."""
        assert normalize_digest(f"SHA256:{_HEX.upper()}") == _DIGEST
        assert normalize_digest(_HEX) == _DIGEST
        assert normalize_digest("not-a-digest") == ""
        assert normalize_digest("") == ""

    def test_normalize_repository_url_strips_trailing_slash(self) -> None:
        """Trailing slashes are stripped for comparison."""
        assert normalize_repository_url(f"{_REPO_URL}/") == _REPO_URL
        assert normalize_repository_url(_REPO_URL) == _REPO_URL

    def test_purl_repository_url_parses_exact_qualifier(self) -> None:
        """Qualifier is URI-decoded; missing qualifier returns None."""
        enc = quote(_REPO_URL, safe="")
        assert (
            purl_repository_url(f"pkg:npm/x@1?repository_url={enc}") == _REPO_URL
        )
        assert purl_repository_url("pkg:npm/x@1") is None

    def test_image_for_tarball_resolves_digest_parent(
        self, tmp_path: Path
    ) -> None:
        """Walks up to sha256_* and matches images.txt."""
        digest_dir = tmp_path / f"sha256_{_HEX}"
        digest_dir.mkdir()
        tgz = digest_dir / "pkg-1.0.0.tgz"
        tgz.write_bytes(b"x")
        assert image_for_tarball(tgz, [_IMAGE]) == _IMAGE
        other = "quay.io/other@sha256:" + "11" * 32
        assert image_for_tarball(tgz, [other]) is None

    def test_cdx_identity_and_repository_url(self, tmp_path: Path) -> None:
        """Identity match plus exact repository_url qualifier compare."""
        doc = _cdx_doc(tmp_path / "pkg.bom.json", repository_url=_REPO_URL)
        assert cdx_identity_matches(doc, name="express", version="4.22.0")
        assert cdx_repository_url_matches(doc, _REPO_URL)
        assert cdx_repository_url_matches(doc, f"{_REPO_URL}/")
        assert not cdx_repository_url_matches(doc, "https://registry.npmjs.org")

        prefix = _cdx_doc(
            tmp_path / "prefix.bom.json",
            repository_url=f"{_REPO_URL}-evil",
        )
        assert not cdx_repository_url_matches(prefix, _REPO_URL)

        nested = _cdx_doc(
            tmp_path / "nested.bom.json",
            repository_url=f"{_REPO_URL}/anything",
        )
        assert not cdx_repository_url_matches(nested, _REPO_URL)


class TestReferrerRowsFromDiscoverJson:
    """SBOM-local oras discover JSON parsing."""

    def test_referrers_shape(self) -> None:
        """Newer oras referrers key is preferred."""
        rows = referrer_rows_from_discover_json(
            {"referrers": [{"digest": _DIGEST}], "manifests": []}
        )
        assert rows == [{"digest": _DIGEST}]

    def test_manifests_shape(self) -> None:
        """Oras 1.2 manifests key is accepted when referrers is absent."""
        rows = referrer_rows_from_discover_json(
            {"manifests": [{"digest": _DIGEST}]}
        )
        assert rows == [{"digest": _DIGEST}]

    def test_empty_lists(self) -> None:
        """Empty referrers/manifests return an empty list."""
        assert referrer_rows_from_discover_json({"referrers": []}) == []
        assert referrer_rows_from_discover_json({"manifests": []}) == []
        assert referrer_rows_from_discover_json({"referrers": None}) == []

    def test_missing_both_keys_fails(self) -> None:
        """Missing referrers and manifests fails closed."""
        with pytest.raises(click.ClickException, match="missing referrers"):
            referrer_rows_from_discover_json({"not_referrers": []})

    def test_non_array_fails(self) -> None:
        """Non-array referrers/manifests fails closed."""
        with pytest.raises(click.ClickException, match="is not an array"):
            referrer_rows_from_discover_json({"referrers": {}})


class TestSnapshotAuthFile:
    """select-oci-auth wrapper."""

    @patch("slan_cuan.javascript.sbom.shutil.which", return_value=None)
    def test_missing_helper_fails(self, _which: MagicMock) -> None:
        """Missing select-oci-auth fails before discover."""
        with pytest.raises(
            click.ClickException, match="select-oci-auth not found"
        ):
            snapshot_auth_file(_IMAGE)

    @patch("slan_cuan.javascript.sbom.subprocess.run")
    @patch(
        "slan_cuan.javascript.sbom.shutil.which",
        return_value="/bin/select-oci-auth",
    )
    def test_writes_auth_file(
        self, _which: MagicMock, mock_run: MagicMock, tmp_path: Path
    ) -> None:
        """Non-empty auths are written to a temp registry config."""
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout=json.dumps({"auths": {"quay.io": {"auth": "x"}}}),
            stderr="",
        )
        auth = snapshot_auth_file(_IMAGE)
        assert auth is not None
        try:
            assert json.loads(auth.read_text())["auths"]["quay.io"]["auth"] == "x"
        finally:
            auth.unlink(missing_ok=True)

    @patch("slan_cuan.javascript.sbom.subprocess.run")
    @patch(
        "slan_cuan.javascript.sbom.shutil.which",
        return_value="/bin/select-oci-auth",
    )
    def test_empty_auths_returns_none(
        self, _which: MagicMock, mock_run: MagicMock
    ) -> None:
        """Empty auths warn and return None (ambient docker config fallback)."""
        mock_run.return_value = MagicMock(
            returncode=0, stdout=json.dumps({"auths": {}}), stderr=""
        )
        assert snapshot_auth_file(_IMAGE) is None


class TestFindMatchingSbom:
    """Discover / pull / match orchestration."""

    def test_missing_images_txt_fails(self, tmp_path: Path) -> None:
        """Empty or missing images.txt fails closed (SBOM required)."""
        tgz = tmp_path / "pkg.tgz"
        tgz.write_bytes(b"x")
        with pytest.raises(click.ClickException, match="no snapshot image list"):
            find_matching_sbom(
                tgz,
                name="express",
                version="4.22.0",
                images_txt=tmp_path / "images.txt",
                cache_dir=tmp_path / "cache",
                repository_url=_REPO_URL,
            )

    @patch("slan_cuan.javascript.sbom.snapshot_auth_file", return_value=None)
    @patch("slan_cuan.javascript.sbom.oci.pull")
    @patch("slan_cuan.javascript.sbom._discover_referrers")
    def test_finds_matching_referrer(
        self,
        mock_discover: MagicMock,
        mock_pull: MagicMock,
        _auth: MagicMock,
        tmp_path: Path,
    ) -> None:
        """Pulls the referrer and returns the matching CycloneDX file."""
        images_txt, tgz = _tgz_under_digest(tmp_path)
        cache = tmp_path / "cache"
        mock_discover.return_value = [
            {
                "reference": f"quay.io/light-factory/pkg@{_DIGEST}",
                "digest": _DIGEST,
                "artifactType": DEFAULT_SBOM_ARTIFACT_TYPE,
            }
        ]

        def _pull(_ref: object, out: Path, **_kwargs: object) -> None:
            _cdx_doc(out / "pkg.bom.json", repository_url=_REPO_URL)

        mock_pull.side_effect = _pull

        matched = find_matching_sbom(
            tgz,
            name="express",
            version="4.22.0",
            images_txt=images_txt,
            cache_dir=cache,
            repository_url=_REPO_URL,
        )
        assert matched is not None
        assert matched.name == "pkg.bom.json"
        assert cdx_identity_matches(matched, name="express", version="4.22.0")

    @patch("slan_cuan.javascript.sbom.oci.pull")
    @patch("slan_cuan.javascript.sbom._discover_referrers")
    def test_empty_referrers_fails(
        self,
        mock_discover: MagicMock,
        mock_pull: MagicMock,
        tmp_path: Path,
    ) -> None:
        """Empty referrer list fails closed (SBOM required)."""
        images_txt, tgz = _tgz_under_digest(tmp_path)
        mock_discover.return_value = []
        with pytest.raises(click.ClickException, match="no CycloneDX referrer"):
            find_matching_sbom(
                tgz,
                name="express",
                version="4.22.0",
                images_txt=images_txt,
                cache_dir=tmp_path / "cache",
                repository_url=_REPO_URL,
            )
        mock_pull.assert_not_called()

    @patch("slan_cuan.javascript.sbom.oci.pull")
    @patch("slan_cuan.javascript.sbom._discover_referrers")
    def test_wrong_artifact_type_skipped(
        self,
        mock_discover: MagicMock,
        mock_pull: MagicMock,
        tmp_path: Path,
    ) -> None:
        """Rows with a non-matching artifactType are skipped."""
        images_txt, tgz = _tgz_under_digest(tmp_path)
        mock_discover.return_value = [
            {
                "digest": _DIGEST,
                "artifactType": "application/vnd.example.other",
            }
        ]
        with pytest.raises(click.ClickException, match="no CycloneDX referrer"):
            find_matching_sbom(
                tgz,
                name="express",
                version="4.22.0",
                images_txt=images_txt,
                cache_dir=tmp_path / "cache",
                repository_url=_REPO_URL,
            )
        mock_pull.assert_not_called()

    @patch("slan_cuan.javascript.sbom._discover_referrers")
    def test_missing_digest_fails(
        self, mock_discover: MagicMock, tmp_path: Path
    ) -> None:
        """Referrer row without a sha256 digest fails closed."""
        images_txt, tgz = _tgz_under_digest(tmp_path)
        mock_discover.return_value = [
            {"reference": "quay.io/light-factory/pkg:tag", "artifactType": ""}
        ]
        with pytest.raises(click.ClickException, match="no sha256 digest"):
            find_matching_sbom(
                tgz,
                name="express",
                version="4.22.0",
                images_txt=images_txt,
                cache_dir=tmp_path / "cache",
                repository_url=_REPO_URL,
            )

    @patch("slan_cuan.javascript.sbom.snapshot_auth_file", return_value=None)
    @patch("slan_cuan.javascript.sbom.oci.pull")
    @patch("slan_cuan.javascript.sbom._discover_referrers")
    def test_repository_url_mismatch_fails(
        self,
        mock_discover: MagicMock,
        mock_pull: MagicMock,
        _auth: MagicMock,
        tmp_path: Path,
    ) -> None:
        """Identity match with wrong repository_url fails closed."""
        images_txt, tgz = _tgz_under_digest(tmp_path)
        mock_discover.return_value = [
            {
                "digest": _DIGEST,
                "artifactType": DEFAULT_SBOM_ARTIFACT_TYPE,
            }
        ]

        def _pull(_ref: object, out: Path, **_kwargs: object) -> None:
            _cdx_doc(
                out / "pkg.bom.json",
                repository_url="https://registry.npmjs.org",
            )

        mock_pull.side_effect = _pull

        with pytest.raises(click.ClickException, match="repository_url mismatch"):
            find_matching_sbom(
                tgz,
                name="express",
                version="4.22.0",
                images_txt=images_txt,
                cache_dir=tmp_path / "cache",
                repository_url=_REPO_URL,
            )

    @patch("slan_cuan.javascript.sbom.snapshot_auth_file", return_value=None)
    @patch("slan_cuan.javascript.sbom.oci.pull")
    @patch("slan_cuan.javascript.sbom._discover_referrers")
    def test_multiple_matches_fail(
        self,
        mock_discover: MagicMock,
        mock_pull: MagicMock,
        _auth: MagicMock,
        tmp_path: Path,
    ) -> None:
        """Two distinct matching documents fail closed."""
        images_txt, tgz = _tgz_under_digest(tmp_path)
        other_hex = "cd" * 32
        mock_discover.return_value = [
            {
                "digest": _DIGEST,
                "artifactType": DEFAULT_SBOM_ARTIFACT_TYPE,
            },
            {
                "digest": f"sha256:{other_hex}",
                "artifactType": DEFAULT_SBOM_ARTIFACT_TYPE,
            },
        ]

        def _pull(_ref: object, out: Path, **_kwargs: object) -> None:
            # Distinct valid CDX so sha256 hashes differ across pulls.
            doc = _cdx_doc(out / "pkg.bom.json", repository_url=_REPO_URL)
            data = json.loads(doc.read_text())
            data["serialNumber"] = f"urn:uuid:{out.name}"
            doc.write_text(json.dumps(data))

        mock_pull.side_effect = _pull

        with pytest.raises(click.ClickException, match="multiple CycloneDX"):
            find_matching_sbom(
                tgz,
                name="express",
                version="4.22.0",
                images_txt=images_txt,
                cache_dir=tmp_path / "cache",
                repository_url=_REPO_URL,
            )

    @patch("slan_cuan.javascript.sbom._discover_referrers")
    def test_discover_error_surfaces(
        self, mock_discover: MagicMock, tmp_path: Path
    ) -> None:
        """Discover ClickException propagates."""
        images_txt, tgz = _tgz_under_digest(tmp_path)
        mock_discover.side_effect = click.ClickException("oras discover failed")
        with pytest.raises(click.ClickException, match="oras discover failed"):
            find_matching_sbom(
                tgz,
                name="express",
                version="4.22.0",
                images_txt=images_txt,
                cache_dir=tmp_path / "cache",
                repository_url=_REPO_URL,
            )

    @patch("slan_cuan.javascript.sbom.snapshot_auth_file", return_value=None)
    @patch("slan_cuan.javascript.sbom.oci.pull")
    @patch("slan_cuan.javascript.sbom._discover_referrers")
    def test_pull_oras_error_surfaces(
        self,
        mock_discover: MagicMock,
        mock_pull: MagicMock,
        _auth: MagicMock,
        tmp_path: Path,
    ) -> None:
        """Pull OrasError becomes ClickException."""
        images_txt, tgz = _tgz_under_digest(tmp_path)
        mock_discover.return_value = [
            {"digest": _DIGEST, "artifactType": DEFAULT_SBOM_ARTIFACT_TYPE}
        ]
        mock_pull.side_effect = OrasError("boom", "boom", 1)
        with pytest.raises(click.ClickException, match="oras pull failed"):
            find_matching_sbom(
                tgz,
                name="express",
                version="4.22.0",
                images_txt=images_txt,
                cache_dir=tmp_path / "cache",
                repository_url=_REPO_URL,
            )


class TestPublishSbom:
    """End-to-end publish_sbom with mocked OCI/cosign/Pulp."""

    def test_missing_repository_url_fails_fast(self, tmp_path: Path) -> None:
        """Empty repository_url fails before discover."""
        client = MagicMock()
        tgz = tmp_path / "pkg.tgz"
        tgz.write_bytes(b"x")
        with pytest.raises(
            click.ClickException, match="--sbom-repository-url is required"
        ):
            publish_sbom(
                client,
                tgz,
                "/pulp/content/1/",
                name="express",
                version="4.22.0",
                sbom_image_prefix="quay.io/org/compliance",
                images_txt=tmp_path / "images.txt",
                cosign_key_path=None,
                cosign_secret_dir=tmp_path,
                predicate_type="https://slsa.dev/provenance/v1",
                build_type="https://konflux-ci.dev/NpmPackageBuild@v1",
                builder_id="https://konflux-ci.dev/calunga",
                repository_url="  ",
            )

    @patch("slan_cuan.javascript.sbom.oci.push")
    @patch("slan_cuan.javascript.sbom.sign_blob")
    @patch("slan_cuan.javascript.sbom.find_matching_sbom")
    def test_publish_signs_pushes_and_labels(
        self,
        mock_find: MagicMock,
        mock_sign: MagicMock,
        mock_push: MagicMock,
        tmp_path: Path,
    ) -> None:
        """Happy path: sign CDX, push CDX + DSSE, set Pulp labels."""
        doc = _cdx_doc(tmp_path / "pkg.bom.json")
        att = tmp_path / "pkg.bom.json.att"
        mock_find.return_value = doc
        mock_sign.side_effect = lambda *_a, **_k: att.write_text("{}") or att
        mock_push.side_effect = [
            "sha256:" + "11" * 32,
            "sha256:" + "22" * 32,
        ]
        client = MagicMock()
        client.get_labels.return_value = {}
        content_href = "/pulp/content/1/"
        tgz = tmp_path / "pkg.tgz"
        tgz.write_bytes(b"x")
        secret = tmp_path / "cosign"
        secret.mkdir()
        (secret / "cosign.key").write_text("key")

        auth = tmp_path / "auth.json"
        auth.write_text("{}")
        digest = publish_sbom(
            client,
            tgz,
            content_href,
            name="express",
            version="4.22.0",
            sbom_image_prefix="quay.io/org/compliance:unused",
            images_txt=tmp_path / "images.txt",
            cosign_key_path=None,
            cosign_secret_dir=secret,
            predicate_type="https://slsa.dev/provenance/v1",
            build_type="https://konflux-ci.dev/NpmPackageBuild@v1",
            builder_id="https://konflux-ci.dev/calunga",
            cache_dir=tmp_path / "cache",
            repository_url=_REPO_URL,
            auth_file=auth,
        )

        assert digest == "sha256:" + "11" * 32
        assert mock_push.call_count == 2
        cdx_call = mock_push.call_args_list[0]
        assert cdx_call.kwargs["media_type"] == DEFAULT_SBOM_ARTIFACT_TYPE
        assert cdx_call.kwargs["auth_file"] == auth
        assert mock_push.call_args_list[1].kwargs["auth_file"] == auth
        client.get_labels.assert_called_once_with(content_href)
        client.set_labels.assert_called_once()
        labels = client.set_labels.call_args[0][1]
        assert labels["lw.sbom_oci_digest"] == digest
        assert labels["lw.sbom_attestation_oci_digest"] == "sha256:" + "22" * 32
        assert labels["lw.oci_registry_base"] == "quay.io/org/compliance"
        assert "tl.sbom_oci_digest" not in labels

    @patch("slan_cuan.javascript.sbom.find_matching_sbom")
    def test_publish_404_on_labels_is_click_error(
        self, mock_find: MagicMock, tmp_path: Path
    ) -> None:
        """Content vanishing between push and labels becomes ClickException."""
        doc = _cdx_doc(tmp_path / "pkg.bom.json")
        mock_find.return_value = doc
        client = MagicMock()
        client.set_labels.side_effect = PulpError(
            "gone", status_code=404, response_body=""
        )
        tgz = tmp_path / "pkg.tgz"
        tgz.write_bytes(b"x")
        secret = tmp_path / "cosign"
        secret.mkdir()
        (secret / "cosign.key").write_text("key")

        with (
            patch("slan_cuan.javascript.sbom.sign_blob") as mock_sign,
            patch("slan_cuan.javascript.sbom.oci.push") as mock_push,
            pytest.raises(click.ClickException, match="vanished"),
        ):
            mock_sign.return_value = tmp_path / "pkg.bom.json.att"
            mock_sign.return_value.write_text("{}")
            mock_push.side_effect = [
                "sha256:" + "11" * 32,
                "sha256:" + "22" * 32,
            ]
            publish_sbom(
                client,
                tgz,
                "/pulp/content/1/",
                name="express",
                version="4.22.0",
                sbom_image_prefix="quay.io/org/compliance",
                images_txt=tmp_path / "images.txt",
                cosign_key_path=None,
                cosign_secret_dir=secret,
                predicate_type="https://slsa.dev/provenance/v1",
                build_type="https://konflux-ci.dev/NpmPackageBuild@v1",
                builder_id="https://konflux-ci.dev/calunga",
                cache_dir=tmp_path / "cache",
                repository_url=_REPO_URL,
            )
