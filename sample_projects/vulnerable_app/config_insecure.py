"""Vulnerable configuration file — hardcoded credentials."""
# flake8: noqa
# type: ignore

# VULN: Hardcoded API Keys (LLM-SEC-001)
OPENAI_API_KEY = "sk-proj-EXAMPLEONLYDONOTUSE0000000000000000"
ANTHROPIC_API_KEY = "sk-ant-EXAMPLEONLYDONOTUSE0000000000000000"
GOOGLE_API_KEY = "AIzaEXAMPLEONLYDONOTUSE0000000000000000"

# Database credentials in config
DB_PASSWORD = "EXAMPLE_ONLY_DO_NOT_USE"
SECRET_KEY = "EXAMPLE_ONLY_DO_NOT_USE"
API_SECRET = "EXAMPLE_ONLY_DO_NOT_USE"

# Configuration
MODEL_CONFIG = {
    "openai_key": OPENAI_API_KEY,
    "anthropic_key": ANTHROPIC_API_KEY,
    "google_key": GOOGLE_API_KEY,
    "model": "gpt-4",
    "temperature": 0.7,
}
