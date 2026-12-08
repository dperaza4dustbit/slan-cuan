"""Tests for one-prefix lw.*/tl.* Pulp label helpers."""

from __future__ import annotations

from slan_cuan.javascript.pulp_labels import (
    expand_for_write,
    get_label,
    key_for_prefix,
    legacy_alias,
    resolve_prefix,
)


class TestLegacyAlias:
    """legacy_alias maps canonical lw.* keys to tl.* twins."""

    def test_aliased_compliance_keys(self) -> None:
        """Known compliance suffixes get a tl.* twin."""
        assert legacy_alias("lw.compliance_level") == "tl.compliance_level"
        assert (
            legacy_alias("lw.compliance_oci_digest") == "tl.compliance_oci_digest"
        )

    def test_non_lw_or_unknown_suffix_returns_none(self) -> None:
        """Non-canonical or unknown keys are not aliased."""
        assert legacy_alias("tl.compliance_level") is None
        assert legacy_alias("lw.unknown_key") is None


class TestResolvePrefix:
    """resolve_prefix picks one family; never mixes."""

    def test_defaults_to_lw_when_empty(self) -> None:
        """New content with no aliased labels uses lw.*."""
        assert resolve_prefix({}) == "lw."

    def test_uses_tl_when_only_legacy_present(self) -> None:
        """tl.*-only units stay on tl.*."""
        assert resolve_prefix({"tl.compliance_level": "L2"}) == "tl."

    def test_prefers_lw_when_canonical_present(self) -> None:
        """Any lw.* aliased value selects the lw family."""
        assert (
            resolve_prefix(
                {
                    "lw.compliance_level": "L3",
                    "tl.compliance_level": "L1",
                }
            )
            == "lw."
        )


class TestGetLabel:
    """get_label reads from the active prefix only."""

    def test_reads_tl_family(self) -> None:
        """tl.*-only labels are returned for canonical keys."""
        labels = {"tl.compliance_oci_digest": "sha256:" + "a" * 64}
        assert get_label(labels, "lw.compliance_oci_digest") == (
            "sha256:" + "a" * 64
        )

    def test_reads_lw_family(self) -> None:
        """lw.* labels are returned when that family is active."""
        labels = {"lw.compliance_level": "L3"}
        assert get_label(labels, "lw.compliance_level") == "L3"


class TestExpandForWrite:
    """expand_for_write rewrites keys to one family; no dual-write."""

    def test_new_content_writes_lw(self) -> None:
        """Creates (no existing labels) write canonical lw.* keys."""
        out = expand_for_write({"lw.compliance_level": "L2"})
        assert out == {"lw.compliance_level": "L2"}

    def test_existing_tl_unit_writes_tl(self) -> None:
        """Updates on a tl.* unit rewrite all keys to tl.* only."""
        out = expand_for_write(
            {
                "lw.compliance_level": "L3",
                "lw.compliance_oci_digest": "sha256:abc",
            },
            existing_labels={"tl.compliance_level": "L1"},
        )
        assert out == {
            "tl.compliance_level": "L3",
            "tl.compliance_oci_digest": "sha256:abc",
        }
        assert "lw.compliance_level" not in out

    def test_key_for_prefix(self) -> None:
        """key_for_prefix rewrites aliased keys and passes others through."""
        assert key_for_prefix("lw.compliance_level", "tl.") == (
            "tl.compliance_level"
        )
        assert key_for_prefix("custom", "tl.") == "custom"
