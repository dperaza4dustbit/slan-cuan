"""Tests for the Pulp Python client (slan_cuan/pulp/clients/python.py)."""

from __future__ import annotations

import httpx
import pytest

from slan_cuan.pulp.clients.python import PulpPythonClient
from slan_cuan.pulp.exceptions import PulpError
from slan_cuan.pulp.models import PulpConfig, PythonContentRow

_REPO = "/api/pulp/d/api/v3/repositories/python/python/r/"
_VERSION = f"{_REPO}versions/3/"


def _config(**overrides: object) -> PulpConfig:
    defaults: dict[str, object] = {
        "base_url": "https://pulp.example.com",
        "verify_ssl": True,
        "domain": "d",
        "username": "user",
        "password": "pass",
    }
    defaults.update(overrides)
    return PulpConfig(**defaults)  # type: ignore[arg-type]


def _client(
    handler: object, config: PulpConfig | None = None
) -> PulpPythonClient:
    client = PulpPythonClient(config or _config(), "r")
    client._client = httpx.Client(
        transport=httpx.MockTransport(handler),  # type: ignore[arg-type]
        base_url="https://pulp.example.com",
    )
    return client


class TestGetRepository:
    """Tests for get_repository()."""

    def test_returns_href_and_latest_version(self) -> None:
        """The exact-name row's hrefs are returned; the name is queried."""
        seen: dict[str, str] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen["path"] = request.url.path
            seen["name"] = request.url.params["name"]
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "name": "other",
                            "pulp_href": "/x/",
                            "latest_version_href": "/x/v/",
                        },
                        {
                            "name": "r",
                            "pulp_href": _REPO,
                            "latest_version_href": _VERSION,
                        },
                    ]
                },
            )

        state = _client(handler).get_repository("r")
        assert (state.pulp_href, state.latest_version_href) == (_REPO, _VERSION)
        assert seen == {
            "path": "/api/pulp/d/api/v3/repositories/python/python/",
            "name": "r",
        }

    def test_missing_repository(self) -> None:
        """No exact-name match is a 404 PulpError."""
        client = _client(lambda r: httpx.Response(200, json={"results": []}))
        with pytest.raises(PulpError, match="not found") as raised:
            client.get_repository("r")
        assert raised.value.status_code == 404

    @pytest.mark.parametrize(
        "row",
        [
            {"name": "r", "pulp_href": _REPO},
            {"name": "r", "latest_version_href": _VERSION},
        ],
    )
    def test_incomplete_row_fails_closed(self, row: dict[str, str]) -> None:
        """A row without both hrefs is an error, not a guess."""
        client = _client(lambda r: httpx.Response(200, json={"results": [row]}))
        with pytest.raises(PulpError, match="latest_version_href"):
            client.get_repository("r")

    def test_domain_required(self) -> None:
        """Without a domain the lookup cannot be built."""
        client = _client(
            lambda r: httpx.Response(200, json={}), _config(domain=None)
        )
        with pytest.raises(PulpError, match="Domain is required"):
            client.get_repository("r")


class TestFindByFilename:
    """Tests for find_by_filename()."""

    def test_filters_by_filename_and_repository_version(self) -> None:
        """Both filters are sent and rows are returned with their digest."""
        seen: dict[str, str] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen.update(request.url.params)
            seen["path"] = request.url.path
            return httpx.Response(
                200,
                json={"results": [{"pulp_href": "/c/1/", "sha256": "a" * 64}]},
            )

        rows = _client(handler).find_by_filename("pkg-1.0.whl", _VERSION)
        assert rows == [PythonContentRow("/c/1/", "pkg-1.0.whl", "a" * 64)]
        assert seen["path"] == "/api/pulp/d/api/v3/content/python/packages/"
        assert seen["filename"] == "pkg-1.0.whl"
        assert seen["repository_version"] == _VERSION

    def test_no_match_is_empty(self) -> None:
        """An unknown filename yields no rows."""
        client = _client(lambda r: httpx.Response(200, json={"results": []}))
        assert client.find_by_filename("pkg.whl", _VERSION) == []

    @pytest.mark.parametrize(
        "row", [{"pulp_href": "/c/1/"}, {"sha256": "a" * 64}]
    )
    def test_row_without_digest_or_href_fails_closed(
        self, row: dict[str, str]
    ) -> None:
        """An unreadable digest must never be treated as a match."""
        client = _client(lambda r: httpx.Response(200, json={"results": [row]}))
        with pytest.raises(PulpError, match="no pulp_href or sha256"):
            client.find_by_filename("pkg.whl", _VERSION)

    def test_domain_required(self) -> None:
        """Without a domain the listing cannot be built."""
        client = _client(
            lambda r: httpx.Response(200, json={}), _config(domain=None)
        )
        with pytest.raises(PulpError, match="Domain is required"):
            client.find_by_filename("pkg.whl", _VERSION)
