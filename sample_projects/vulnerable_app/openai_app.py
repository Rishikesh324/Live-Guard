"""Vulnerable OpenAI integration — contains multiple security issues."""
# flake8: noqa
# type: ignore

import openai
from openai import OpenAI

# VULN: Hardcoded API Key (LLM-SEC-001)
api_key = "sk-proj-abc123def456ghi789jkl012mno345pqr678stu901vwx234"
client = OpenAI(api_key="sk-1234567890abcdefghijklmnopqrstuvwxyz")

# VULN: Missing Input Validation (LLM-SEC-004)
user_input = input("Enter your question: ")

# VULN: Prompt Injection via f-string (LLM-SEC-002)
# VULN: Missing system prompt (LLM-SEC-003)
# VULN: Missing max_tokens (LLM-SEC-009)
response = client.chat.completions.create(
    model="gpt-4",
    messages=[
        {"role": "user", "content": f"Answer this question: {user_input}"},
    ],
)

# VULN: Prompt Injection via .format() (LLM-SEC-002)
prompt_template = "Summarize: {}".format(user_input)

# VULN: Prompt Injection via concatenation (LLM-SEC-002)
prompt_concat = "Translate this: " + user_input

# VULN: Missing Output Validation — eval of LLM response (LLM-SEC-005)
result = response.choices[0].message.content
eval(result)

# VULN: Prompt Logging (LLM-SEC-008)
print(f"User prompt: {prompt}")
import logging
logging.info(f"LLM response: {response}")
