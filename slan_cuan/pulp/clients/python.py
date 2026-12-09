"""Pulp REST API client for Python repository lookups."""

from __future__ import annotations

from slan_cuan.http import parse_json_dict
from slan_cuan.pulp.clients.base import PulpClientBase
from slan_cuan.pulp.constants import (
    PYTHON_CONTENT_API_PATH_TEMPLATE,
    PYTHON_REPO_API_PATH_TEMPLATE,
)
from slan_cuan.pulp.exceptions import PulpError
from slan_cuan.pulp.models import PythonContentRow, PythonRepositoryState


class PulpPythonClient(PulpClientBase):
    """HTTP client for Pulp Python repository state and content lookups.

    Uploads and the plain add-only association go through the ``hosted-pulp``
    CLI (``slan_cuan.pulp.cli``). This client covers what the CLI wrapper does
    not: reading what a repository already holds, and the combined
    add + remove ``modify`` used when replacing stale content.
    """

    _repo_api_path_template = PYTHON_REPO_API_PATH_TEMPLATE
    _repo_not_found_message = (
        "Python repository '{name}' not found. Check --pulp-python-repository."
    )

    def get_repository(self, name: str) -> PythonRepositoryState:
        """Return the named repository's href and latest version href.

        Args:
            name: Exact Python repository name.

        Returns:
            The repository href and the href of its latest version.

        Raises:
            PulpError: If the repository is missing, has no latest version,
                the response is malformed, or the domain is unset.

        """
        if self._config.domain is None:
            raise PulpError(
                "Domain is required for repository lookup. Set --pulp-domain.",
                status_code=0,
                response_body="",
            )
        response = self._request(
            "GET",
            self._repo_api_path_template.format(domain=self._config.domain),
            "Repository lookup",
            params={"name": name},
        )
        data = parse_json_dict(response, "Repository", PulpError)
        results = data.get("results", [])
        rows = (
            [r for r in results if isinstance(r, dict) and r.get("name") == name]
            if isinstance(results, list)
            else []
        )
        if not rows:
            raise PulpError(
                self._repo_not_found_message.format(name=name),
                status_code=404,
                response_body=response.text,
            )
        href = rows[0].get("pulp_href")
        latest = rows[0].get("latest_version_href")
        if not isinstance(href, str) or not isinstance(latest, str):
            raise PulpError(
                f"Python repository '{name}' has no pulp_href or "
                "latest_version_href",
                status_code=0,
                response_body=response.text,
            )
        return PythonRepositoryState(pulp_href=href, latest_version_href=latest)

    def find_by_filename(
        self, filename: str, repository_version_href: str
    ) -> list[PythonContentRow]:
        """List the content units named ``filename`` in a repository version.

        Args:
            filename: Exact distribution filename.
            repository_version_href: Repository version to scope the listing.

        Returns:
            Every matching unit with its sha256 (normally zero or one).

        Raises:
            PulpError: If the request fails, the domain is unset, or a row
                lacks ``pulp_href`` or ``sha256`` (fail closed: an unreadable
                digest must never be treated as a match).

        """
        if self._config.domain is None:
            raise PulpError(
                "Domain is required for content listing. Set --pulp-domain.",
                status_code=0,
                response_body="",
            )
        rows = self.list_content(
            PYTHON_CONTENT_API_PATH_TEMPLATE.format(domain=self._config.domain),
            filename=filename,
            repository_version=repository_version_href,
        )
        found: list[PythonContentRow] = []
        for row in rows:
            href = row.get("pulp_href")
            sha256 = row.get("sha256")
            if not isinstance(href, str) or not isinstance(sha256, str):
                raise PulpError(
                    f"Content row for {filename} has no pulp_href or sha256",
                    status_code=0,
                    response_body=str(row),
                )
            found.append(
                PythonContentRow(pulp_href=href, filename=filename, sha256=sha256)
            )
        return found
