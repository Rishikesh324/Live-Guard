"""Secure configuration — uses environment variables exclusively."""

import os


def get_config() -> dict:
    """Load configuration from environment variables."""
    return {
        "openai_key": os.environ.get("OPENAI_API_KEY", ""),
        "anthropic_key": os.environ.get("ANTHROPIC_API_KEY", ""),
        "google_key": os.environ.get("GOOGLE_API_KEY", ""),
        "model": os.environ.get("LLM_MODEL", "gpt-4"),
        "temperature": float(os.environ.get("LLM_TEMPERATURE", "0.7")),
        "max_tokens": int(os.environ.get("LLM_MAX_TOKENS", "1024")),
    }
