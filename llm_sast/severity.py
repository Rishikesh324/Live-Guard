"""
Severity model for LLM-SAST findings.

Defines severity levels and their properties including display colors
and numerical weights for sorting and aggregation.
"""

from enum import Enum
from typing import Dict, Tuple


class SeverityLevel(Enum):
    """Severity levels for security findings, ordered from most to least severe."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


# Numerical weight for sorting (higher = more severe)
SEVERITY_WEIGHTS: Dict[SeverityLevel, int] = {
    SeverityLevel.CRITICAL: 5,
    SeverityLevel.HIGH: 4,
    SeverityLevel.MEDIUM: 3,
    SeverityLevel.LOW: 2,
    SeverityLevel.INFO: 1,
}

# ANSI color codes for console output: (foreground, background)
SEVERITY_COLORS: Dict[SeverityLevel, Tuple[str, str]] = {
    SeverityLevel.CRITICAL: ("\033[97m", "\033[41m"),   # White on Red
    SeverityLevel.HIGH: ("\033[91m", "\033[0m"),         # Bright Red
    SeverityLevel.MEDIUM: ("\033[93m", "\033[0m"),       # Yellow
    SeverityLevel.LOW: ("\033[96m", "\033[0m"),          # Cyan
    SeverityLevel.INFO: ("\033[37m", "\033[0m"),         # Gray
}

RESET_COLOR = "\033[0m"

# HTML badge colors for reports
SEVERITY_HTML_COLORS: Dict[SeverityLevel, str] = {
    SeverityLevel.CRITICAL: "#dc2626",
    SeverityLevel.HIGH: "#ea580c",
    SeverityLevel.MEDIUM: "#ca8a04",
    SeverityLevel.LOW: "#2563eb",
    SeverityLevel.INFO: "#6b7280",
}


def get_severity_weight(severity: SeverityLevel) -> int:
    """Return the numerical weight of a severity level for sorting.

    Args:
        severity: The severity level to weigh.

    Returns:
        Integer weight (higher = more severe).
    """
    return SEVERITY_WEIGHTS.get(severity, 0)


def colorize_severity(severity: SeverityLevel) -> str:
    """Return the severity name wrapped in ANSI color codes.

    Args:
        severity: The severity level to colorize.

    Returns:
        ANSI-colored string representation of the severity.
    """
    fg, bg = SEVERITY_COLORS.get(severity, ("\033[0m", "\033[0m"))
    return f"{bg}{fg} {severity.value} {RESET_COLOR}"


def severity_from_string(value: str) -> SeverityLevel:
    """Parse a severity level from a string value.

    Args:
        value: String representation (case-insensitive).

    Returns:
        Matching SeverityLevel enum member.

    Raises:
        ValueError: If the string does not match any severity level.
    """
    normalized = value.strip().upper()
    try:
        return SeverityLevel(normalized)
    except ValueError:
        valid = ", ".join(s.value for s in SeverityLevel)
        raise ValueError(
            f"Invalid severity '{value}'. Valid options: {valid}"
        )
