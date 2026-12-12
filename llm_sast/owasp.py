"""OWASP Top 10 for LLM Applications, with a crosswalk for the paper's 2025 labels."""

from enum import Enum

OWASP_EDITION = 2026
OWASP_URL = "https://genai.owasp.org/top-10-for-llm-applications-2026/"


class OWASPCategory(Enum):
    """Current identifiers. The second label is the corresponding 2025 risk."""

    def __new__(cls, current, previous, description):
        member = object.__new__(cls)
        member._value_ = current
        member.label_2025 = previous
        member.description = description
        return member

    LLM01 = (
        "LLM01:2026 Prompt Injection",
        "LLM01:2025 Prompt Injection",
        "External input can change instructions or influence an action selected by a model.",
    )
    LLM02 = (
        "LLM02:2026 Sensitive Information Disclosure",
        "LLM02:2025 Sensitive Information Disclosure",
        "An application can expose credentials, personal data or other confidential information.",
    )
    LLM03 = (
        "LLM03:2026 Excessive Agency",
        "LLM06:2025 Excessive Agency",
        "Tools may grant a model more permissions or autonomy than its task requires.",
    )
    LLM04 = (
        "LLM04:2026 Supply Chain",
        "LLM03:2025 Supply Chain",
        "Dependencies, model artifacts or external data can undermine application integrity.",
    )
    LLM05 = (
        "LLM05:2026 Data and Model Poisoning",
        "LLM04:2025 Data and Model Poisoning",
        "Changes to training data, tuning data or model parameters can alter model behavior.",
    )
    LLM06 = (
        "LLM06:2026 Unbounded Consumption",
        "LLM10:2025 Unbounded Consumption",
        "Unbounded requests and output generation can exhaust compute or financial budgets.",
    )
    LLM07 = (
        "LLM07:2026 Misinformation",
        "LLM09:2025 Misinformation",
        "Unverified generated claims can mislead users and downstream applications.",
    )
    LLM08 = (
        "LLM08:2026 Hidden Context Exposure",
        "LLM07:2025 System Prompt Leakage",
        "Model responses can reveal private instructions or other hidden application context.",
    )
    LLM09 = (
        "LLM09:2026 Vector and Embedding Weaknesses",
        "LLM08:2025 Vector and Embedding Weaknesses",
        "Vector stores and retrieval controls can expose or corrupt retrieved context.",
    )
    LLM10 = (
        "LLM10:2026 Improper Output Handling",
        "LLM05:2025 Improper Output Handling",
        "Downstream components can treat unvalidated model output as trusted data.",
    )


OWASP_DESCRIPTIONS = {category: category.description for category in OWASPCategory}
OWASP_REFERENCES = {category: OWASP_URL for category in OWASPCategory}


def get_owasp_description(category: OWASPCategory) -> str:
    return OWASP_DESCRIPTIONS.get(category, "No description available.")


def get_owasp_reference(category: OWASPCategory) -> str:
    return OWASP_REFERENCES.get(category, "")


def owasp_from_string(value: str, *, edition: int | None = None) -> OWASPCategory:
    """Resolve an ID, name or full label. Bare IDs default to the current edition."""
    normalized = " ".join(value.casefold().split())
    for category in OWASPCategory:
        for year, label in ((OWASP_EDITION, category.value), (2025, category.label_2025)):
            if edition is not None and year != edition:
                continue
            full = label.casefold()
            identifier, title = full.split(" ", 1)
            code = identifier.split(":")[0]
            if normalized in (full, identifier, title, f"{code}: {title}", f"{code} {title}"):
                return category
            if normalized == code and year == (OWASP_EDITION if edition is None else edition):
                return category
    raise ValueError(f"Invalid OWASP category {value!r} for edition {edition!r}")
