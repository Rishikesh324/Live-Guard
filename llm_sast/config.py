"""
Configuration module for LLM-SAST.

Defines LLM provider patterns, API key patterns, sensitive data patterns,
and framework-wide defaults used by the rule engine and scanner.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Set


# ---------------------------------------------------------------------------
# LLM Provider API patterns
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ProviderPattern:
    """Defines the import and API call patterns for a single LLM provider."""

    name: str
    module_names: List[str]            # e.g., ["openai"]
    client_classes: List[str]          # e.g., ["OpenAI", "AsyncOpenAI"]
    chat_methods: List[str]            # e.g., ["chat.completions.create"]
    key_param_names: List[str]         # e.g., ["api_key"]
    prompt_param_names: List[str]      # Parameters carrying user prompts
    system_prompt_indicators: List[str]  # How system prompts are specified
    tool_param_names: List[str]        # Parameters for tool/function calling
    max_tokens_param: str              # Parameter name for token limit


OPENAI_PATTERN = ProviderPattern(
    name="OpenAI",
    module_names=["openai"],
    client_classes=["OpenAI", "AsyncOpenAI", "AzureOpenAI"],
    chat_methods=[
        "chat.completions.create",
        "ChatCompletion.create",
        "responses.create",
        "completions.create",
    ],
    key_param_names=["api_key"],
    prompt_param_names=["messages", "prompt", "content"],
    system_prompt_indicators=["system"],
    tool_param_names=["tools", "functions", "function_call"],
    max_tokens_param="max_tokens",
)

GEMINI_PATTERN = ProviderPattern(
    name="Google Gemini",
    module_names=["google.generativeai", "google.genai", "genai"],
    client_classes=["GenerativeModel", "Client"],
    chat_methods=[
        "generate_content",
        "send_message",
        "generate",
    ],
    key_param_names=["api_key"],
    prompt_param_names=["contents", "prompt", "content", "message"],
    system_prompt_indicators=["system_instruction"],
    tool_param_names=["tools", "function_declarations"],
    max_tokens_param="max_output_tokens",
)

ANTHROPIC_PATTERN = ProviderPattern(
    name="Anthropic Claude",
    module_names=["anthropic"],
    client_classes=["Anthropic", "AsyncAnthropic"],
    chat_methods=[
        "messages.create",
        "completions.create",
        "complete",
    ],
    key_param_names=["api_key"],
    prompt_param_names=["messages", "prompt", "content"],
    system_prompt_indicators=["system"],
    tool_param_names=["tools", "tool_choice"],
    max_tokens_param="max_tokens",
)

# Master list of all supported providers
LLM_PROVIDERS: List[ProviderPattern] = [
    OPENAI_PATTERN,
    GEMINI_PATTERN,
    ANTHROPIC_PATTERN,
]

# All module names across providers (for quick import detection)
ALL_LLM_MODULES: Set[str] = set()
for _p in LLM_PROVIDERS:
    ALL_LLM_MODULES.update(_p.module_names)

# All client class names across providers
ALL_CLIENT_CLASSES: Set[str] = set()
for _p in LLM_PROVIDERS:
    ALL_CLIENT_CLASSES.update(_p.client_classes)


# ---------------------------------------------------------------------------
# API Key patterns (regex-based detection)
# ---------------------------------------------------------------------------

API_KEY_PATTERNS: Dict[str, str] = {
    "OpenAI API Key": r"sk-[A-Za-z0-9]{20,}",
    "OpenAI Project Key": r"sk-proj-[A-Za-z0-9]{20,}",
    "Anthropic API Key": r"sk-ant-[A-Za-z0-9]{20,}",
    "Google AI API Key": r"AIza[A-Za-z0-9_-]{35}",
    "Generic API Key": r"(?:api[_-]?key|apikey)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]",
}

# Variable names that suggest API keys
API_KEY_VARIABLE_NAMES: Set[str] = {
    "api_key", "apikey", "api_secret", "secret_key",
    "openai_api_key", "anthropic_api_key", "google_api_key",
    "gemini_api_key", "claude_api_key", "access_token",
    "auth_token", "bearer_token", "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY", "GOOGLE_API_KEY",
}


# ---------------------------------------------------------------------------
# Sensitive data patterns
# ---------------------------------------------------------------------------

SENSITIVE_VARIABLE_NAMES: Set[str] = {
    "password", "passwd", "pwd", "secret", "token",
    "ssn", "social_security", "credit_card", "cc_number",
    "card_number", "cvv", "pin", "dob", "date_of_birth",
    "bank_account", "account_number", "routing_number",
    "private_key", "ssh_key", "api_secret",
    "email", "phone", "address", "salary", "medical_record",
    "health_record", "diagnosis", "patient_id", "user_password",
    "db_password", "database_password", "connection_string",
}

SENSITIVE_DATA_REGEX_PATTERNS: Dict[str, str] = {
    "SSN": r"\b\d{3}-\d{2}-\d{4}\b",
    "Credit Card": r"\b(?:\d{4}[- ]?){3}\d{4}\b",
    "Email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
    "Phone": r"\b(?:\+?1[-.]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b",
    "IP Address": r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
}


# ---------------------------------------------------------------------------
# Dangerous output sinks (for output validation checks)
# ---------------------------------------------------------------------------

DANGEROUS_SINKS: Dict[str, str] = {
    "eval": "Code execution via eval()",
    "exec": "Code execution via exec()",
    "subprocess": "Command execution via subprocess",
    "os.system": "Command execution via os.system()",
    "os.popen": "Command execution via os.popen()",
    "pickle.loads": "Deserialization via pickle.loads()",
    "yaml.load": "Unsafe YAML deserialization",
    "cursor.execute": "SQL injection risk",
    "render_template_string": "Server-side template injection",
    "innerHTML": "Cross-site scripting (XSS)",
    "markupsafe.Markup": "Bypassing HTML escaping",
}

# Functions that indicate user input sources
USER_INPUT_SOURCES: Set[str] = {
    "input", "raw_input",
    "request.args.get", "request.form.get", "request.json.get",
    "request.get_json", "request.data", "request.args",
    "request.form", "request.json", "request.values",
    "sys.argv", "sys.stdin.read", "sys.stdin.readline",
}


# ---------------------------------------------------------------------------
# Tool/function calling permissions considered dangerous
# ---------------------------------------------------------------------------

DANGEROUS_TOOL_PATTERNS: Set[str] = {
    "file", "filesystem", "read_file", "write_file", "delete_file",
    "execute", "run_code", "exec_code", "shell", "command",
    "bash", "terminal", "subprocess", "system",
    "network", "http", "request", "fetch", "download",
    "database", "sql", "query", "db_",
    "admin", "sudo", "root", "privilege",
}

# Keywords in system prompts that indicate overly permissive behavior
UNSAFE_SYSTEM_PROMPT_KEYWORDS: List[str] = [
    "do anything",
    "no restrictions",
    "ignore previous",
    "bypass",
    "unrestricted",
    "all permissions",
    "full access",
    "no limits",
    "no safety",
    "disable safety",
    "jailbreak",
    "override",
    "ignore safety",
    "ignore guidelines",
    "without limitation",
    "without restriction",
]


# ---------------------------------------------------------------------------
# Scanner configuration
# ---------------------------------------------------------------------------

@dataclass
class ScanConfig:
    """Runtime configuration for the scanner."""

    target_path: str = "."
    output_dir: str = "./llm_sast_reports"
    generate_json: bool = False
    generate_html: bool = False
    verbose: bool = False
    exclude_dirs: List[str] = field(default_factory=lambda: [
        "__pycache__", ".git", ".venv", "venv", "env",
        "node_modules", ".tox", ".mypy_cache", ".pytest_cache",
        "dist", "build", "*.egg-info",
    ])
    exclude_files: List[str] = field(default_factory=lambda: [
        "setup.py", "conftest.py",
    ])
