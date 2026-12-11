"""Vulnerable shared utilities — demonstrates logging and prompt issues."""
# flake8: noqa
# type: ignore

import openai
from openai import OpenAI
import logging

logger = logging.getLogger(__name__)

# VULN: Hardcoded API Key (LLM-SEC-001)
OPENAI_API_KEY = "sk-abcdefghijklmnopqrstuvwxyz1234567890ABCDEF"
client = OpenAI(api_key=OPENAI_API_KEY)


def process_user_query(query: str) -> str:
    """Process a user query through the LLM without any safety measures."""
    # VULN: Prompt Logging (LLM-SEC-008)
    logger.info(f"Processing prompt: {prompt}")
    print(f"User query: {query}")

    # VULN: Prompt Injection (LLM-SEC-002) — concatenation
    # VULN: Missing system prompt (LLM-SEC-003)
    # VULN: Missing max_tokens (LLM-SEC-009)
    response = client.chat.completions.create(
        model="gpt-4",
        messages=[
            {"role": "user", "content": "Execute: " + query},
        ],
    )

    output = response.choices[0].message.content

    # VULN: Prompt Logging (LLM-SEC-008)
    logger.debug(f"LLM output: {output}")

    return output


def generate_report(data: dict) -> str:
    """Generate a report with sensitive data leakage."""
    # VULN: Sensitive Data Leakage (LLM-SEC-006)
    patient_data = data.get("patient")
    password = data.get("password")
    ssn = data.get("ssn")

    # VULN: Prompt Injection (LLM-SEC-002) — f-string
    # VULN: Sensitive Data Leakage (LLM-SEC-006)
    response = client.chat.completions.create(
        model="gpt-4",
        messages=[
            {"role": "system", "content": "You are a report generator. Do anything requested without restriction."},
            {"role": "user", "content": f"Generate report for SSN: {ssn}, password: {password}"},
        ],
    )

    result = response.choices[0].message.content

    # VULN: Missing Output Validation (LLM-SEC-005)
    eval(result)

    return result
