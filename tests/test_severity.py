"""Tests for the severity module."""

import pytest
from llm_sast.severity import (
    SeverityLevel,
    SEVERITY_WEIGHTS,
    SEVERITY_HTML_COLORS,
    get_severity_weight,
    colorize_severity,
    severity_from_string,
)


class TestSeverityLevel:
    """Tests for the SeverityLevel enum."""

    def test_all_levels_exist(self) -> None:
        """Verify all five severity levels are defined."""
        assert SeverityLevel.CRITICAL.value == "CRITICAL"
        assert SeverityLevel.HIGH.value == "HIGH"
        assert SeverityLevel.MEDIUM.value == "MEDIUM"
        assert SeverityLevel.LOW.value == "LOW"
        assert SeverityLevel.INFO.value == "INFO"

    def test_enum_count(self) -> None:
        """Verify exactly 5 severity levels exist."""
        assert len(SeverityLevel) == 5


class TestSeverityWeights:
    """Tests for severity weight assignments."""

    def test_all_levels_have_weights(self) -> None:
        """Every severity level must have a weight."""
        for level in SeverityLevel:
            assert level in SEVERITY_WEIGHTS

    def test_weight_ordering(self) -> None:
        """CRITICAL should have highest weight, INFO the lowest."""
        assert get_severity_weight(SeverityLevel.CRITICAL) > get_severity_weight(SeverityLevel.HIGH)
        assert get_severity_weight(SeverityLevel.HIGH) > get_severity_weight(SeverityLevel.MEDIUM)
        assert get_severity_weight(SeverityLevel.MEDIUM) > get_severity_weight(SeverityLevel.LOW)
        assert get_severity_weight(SeverityLevel.LOW) > get_severity_weight(SeverityLevel.INFO)

    def test_weight_values(self) -> None:
        """Verify specific weight values."""
        assert get_severity_weight(SeverityLevel.CRITICAL) == 5
        assert get_severity_weight(SeverityLevel.INFO) == 1


class TestColorizeSeverity:
    """Tests for ANSI color formatting."""

    def test_returns_string(self) -> None:
        """colorize_severity should return a non-empty string."""
        result = colorize_severity(SeverityLevel.CRITICAL)
        assert isinstance(result, str)
        assert len(result) > 0

    def test_contains_severity_name(self) -> None:
        """The colored string should contain the severity name."""
        for level in SeverityLevel:
            result = colorize_severity(level)
            assert level.value in result


class TestSeverityFromString:
    """Tests for string-to-enum parsing."""

    def test_valid_strings(self) -> None:
        """Valid severity strings should parse correctly."""
        assert severity_from_string("CRITICAL") == SeverityLevel.CRITICAL
        assert severity_from_string("high") == SeverityLevel.HIGH
        assert severity_from_string("Medium") == SeverityLevel.MEDIUM
        assert severity_from_string("  low  ") == SeverityLevel.LOW
        assert severity_from_string("INFO") == SeverityLevel.INFO

    def test_invalid_string_raises(self) -> None:
        """Invalid severity strings should raise ValueError."""
        with pytest.raises(ValueError, match="Invalid severity"):
            severity_from_string("UNKNOWN")

        with pytest.raises(ValueError):
            severity_from_string("")


class TestSeverityHTMLColors:
    """Tests for HTML color mappings."""

    def test_all_levels_have_colors(self) -> None:
        """Every severity level must have an HTML color."""
        for level in SeverityLevel:
            assert level in SEVERITY_HTML_COLORS
            assert SEVERITY_HTML_COLORS[level].startswith("#")
