"""Vulnerable configuration file — hardcoded credentials."""
# flake8: noqa
# type: ignore

# VULN: Hardcoded API Keys (LLM-SEC-001)
OPENAI_API_KEY = "sk-proj-realkey123abc456def789ghi012jkl345mno678"
ANTHROPIC_API_KEY = "sk-ant-api03-realkey456def789ghi012jkl345mno678pqr"
GOOGLE_API_KEY = "AIzaSyB1C2D3E4F5G6H7I8J9K0L1M2N3O4P5Q6R7S8T"

# Database credentials in config
DB_PASSWORD = "admin123"
SECRET_KEY = "my-super-secret-key-do-not-share"
API_SECRET = "secret_token_abcdefghij1234567890"

# Configuration
MODEL_CONFIG = {
    "openai_key": OPENAI_API_KEY,
    "anthropic_key": ANTHROPIC_API_KEY,
    "google_key": GOOGLE_API_KEY,
    "model": "gpt-4",
    "temperature": 0.7,
}
