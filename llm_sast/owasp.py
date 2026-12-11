"""
OWASP Top 10 for LLM Applications mapping.

Maps detected vulnerabilities to the OWASP Top 10 for Large Language Model
Applications (2025) categories with descriptions and reference URLs.
"""

from enum import Enum


class OWASPCategory(Enum):
    """OWASP Top 10 for LLM Applications, 2025 edition."""

    LLM01 = "LLM01:2025 Prompt Injection"
    LLM02 = "LLM02:2025 Sensitive Information Disclosure"
    LLM03 = "LLM03:2025 Supply Chain"
    LLM04 = "LLM04:2025 Data and Model Poisoning"
    LLM05 = "LLM05:2025 Improper Output Handling"
    LLM06 = "LLM06:2025 Excessive Agency"
    LLM07 = "LLM07:2025 System Prompt Leakage"
    LLM08 = "LLM08:2025 Vector and Embedding Weaknesses"
    LLM09 = "LLM09:2025 Misinformation"
    LLM10 = "LLM10:2025 Unbounded Consumption"


OWASP_DESCRIPTIONS = {
    OWASPCategory.LLM01: "External input can alter instructions or control a model-directed action.",
    OWASPCategory.LLM02: "Secrets or private information can cross a disclosure boundary.",
    OWASPCategory.LLM03: "Dependencies, model artifacts or external data can undermine application integrity.",
    OWASPCategory.LLM04: "Modified training or tuning data can change model behavior.",
    OWASPCategory.LLM05: "Downstream components can treat unvalidated model output as trusted data.",
    OWASPCategory.LLM06: "Tools may grant a model more permissions or autonomy than its task requires.",
    OWASPCategory.LLM07: "System instructions may disclose information an application relies on keeping private.",
    OWASPCategory.LLM08: "Vector stores and retrieval controls can expose or corrupt retrieved context.",
    OWASPCategory.LLM09: "Unverified generated claims can mislead users and downstream applications.",
    OWASPCategory.LLM10: "Unbounded requests and output generation can exhaust compute or financial budgets.",
}

OWASP_REFERENCES = {category: "https://genai.owasp.org/llm-top-10/" for category in OWASPCategory}


def get_owasp_description(category: OWASPCategory) -> str:
    """Return the detailed description for an OWASP LLM category.

    Args:
        category: The OWASP category to describe.

    Returns:
        Human-readable description of the category.
    """
    return OWASP_DESCRIPTIONS.get(category, "No description available.")


def get_owasp_reference(category: OWASPCategory) -> str:
    """Return the reference URL for an OWASP LLM category.

    Args:
        category: The OWASP category to look up.

    Returns:
        URL string pointing to the OWASP reference.
    """
    return OWASP_REFERENCES.get(category, "")


def owasp_from_string(value: str) -> OWASPCategory:
    """Parse an OWASP category from a string identifier (e.g., 'LLM01').

    Args:
        value: String identifier like 'LLM01' or 'LLM01: Prompt Injection'.

    Returns:
        Matching OWASPCategory enum member.

    Raises:
        ValueError: If the string does not match any OWASP category.
    """
    normalized = value.strip().upper()
    # Try matching by the enum name first (e.g., "LLM01")
    for cat in OWASPCategory:
        if cat.name == normalized or normalized in cat.value.upper():
            return cat
    valid = ", ".join(c.name for c in OWASPCategory)
    raise ValueError(
        f"Invalid OWASP category '{value}'. Valid options: {valid}"
    )
