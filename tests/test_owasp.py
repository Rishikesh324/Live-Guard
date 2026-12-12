"""Tests for the OWASP mapping module."""

import pytest
from llm_sast.owasp import (
    OWASPCategory,
    OWASP_DESCRIPTIONS,
    OWASP_REFERENCES,
    get_owasp_description,
    get_owasp_reference,
    owasp_from_string,
)


class TestOWASPCategory:
    """Tests for the OWASPCategory enum."""

    def test_all_ten_categories_exist(self) -> None:
        """Verify all 10 OWASP LLM categories are defined."""
        expected = [f"LLM{i:02d}" for i in range(1, 11)]
        actual = [cat.name for cat in OWASPCategory]
        assert actual == expected

    def test_category_values_contain_names(self) -> None:
        """Each category value should start with its code."""
        for cat in OWASPCategory:
            assert cat.value.startswith(cat.name + ":")

    def test_enum_count(self) -> None:
        """Exactly 10 OWASP categories must exist."""
        assert len(OWASPCategory) == 10


class TestOWASPDescriptions:
    """Tests for OWASP category descriptions."""

    def test_all_categories_have_descriptions(self) -> None:
        """Every OWASP category must have a description."""
        for cat in OWASPCategory:
            desc = get_owasp_description(cat)
            assert isinstance(desc, str)
            assert len(desc) > 20, f"Description too short for {cat.name}"

    def test_descriptions_are_unique(self) -> None:
        """All descriptions should be unique."""
        descriptions = [get_owasp_description(cat) for cat in OWASPCategory]
        assert len(descriptions) == len(set(descriptions))


class TestOWASPReferences:
    """Tests for OWASP reference URLs."""

    def test_all_categories_have_references(self) -> None:
        """Every category should have a reference URL."""
        for cat in OWASPCategory:
            ref = get_owasp_reference(cat)
            assert isinstance(ref, str)
            assert ref.startswith("https://")

    def test_references_point_to_owasp(self) -> None:
        """All references should point to OWASP."""
        for cat in OWASPCategory:
            assert "owasp.org" in get_owasp_reference(cat)


class TestOWASPFromString:
    """Tests for string-to-enum parsing."""

    def test_parse_by_name(self) -> None:
        """Parsing by enum name (e.g., 'LLM01') should work."""
        assert owasp_from_string("LLM01") == OWASPCategory.LLM01
        assert owasp_from_string("LLM10") == OWASPCategory.LLM10

    def test_parse_case_insensitive(self) -> None:
        """Parsing should be case-insensitive."""
        assert owasp_from_string("llm01") == OWASPCategory.LLM01
        assert owasp_from_string("Llm05") == OWASPCategory.LLM05

    def test_parse_by_partial_value(self) -> None:
        """Parsing by partial value string should work."""
        assert owasp_from_string("PROMPT INJECTION") == OWASPCategory.LLM01

    def test_invalid_string_raises(self) -> None:
        """Invalid category strings should raise ValueError."""
        with pytest.raises(ValueError, match="Invalid OWASP"):
            owasp_from_string("INVALID")

        with pytest.raises(ValueError):
            owasp_from_string("LLM99")


@pytest.mark.parametrize("current,previous", [
    ("LLM01", "LLM01"), ("LLM02", "LLM02"), ("LLM03", "LLM06"),
    ("LLM04", "LLM03"), ("LLM05", "LLM04"), ("LLM06", "LLM10"),
    ("LLM07", "LLM09"), ("LLM08", "LLM07"), ("LLM09", "LLM08"),
    ("LLM10", "LLM05"),
])
def test_edition_crosswalk(current, previous):
    category = OWASPCategory[current]
    assert category.value.startswith(current + ":2026 ")
    assert category.label_2025.startswith(previous + ":2025 ")
    assert owasp_from_string(previous, edition=2025) is category
    assert owasp_from_string(category.label_2025) is category
    assert owasp_from_string(category.value) is category
    assert owasp_from_string(previous + ":2025") is category


def test_conflicting_or_ambiguous_identifiers():
    assert owasp_from_string("LLM05") is OWASPCategory.LLM05
    assert owasp_from_string("LLM05: Improper Output Handling") is OWASPCategory.LLM10
    assert owasp_from_string("System Prompt Leakage") is OWASPCategory.LLM08
    with pytest.raises(ValueError):
        owasp_from_string("LLM06:2025", edition=2026)
    with pytest.raises(ValueError):
        owasp_from_string("LLM06:2026 Excessive Agency")
    with pytest.raises(ValueError):
        owasp_from_string("")
