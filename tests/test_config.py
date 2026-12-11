"""Tests for the config module."""

from llm_sast.config import (
    ALL_CLIENT_CLASSES,
    ALL_LLM_MODULES,
    API_KEY_PATTERNS,
    API_KEY_VARIABLE_NAMES,
    ANTHROPIC_PATTERN,
    DANGEROUS_SINKS,
    GEMINI_PATTERN,
    LLM_PROVIDERS,
    OPENAI_PATTERN,
    SENSITIVE_VARIABLE_NAMES,
    ScanConfig,
    USER_INPUT_SOURCES,
)


class TestProviderPatterns:
    """Tests for LLM provider pattern definitions."""

    def test_three_providers_defined(self) -> None:
        """Exactly 3 providers should be in the registry."""
        assert len(LLM_PROVIDERS) == 3

    def test_openai_pattern(self) -> None:
        """OpenAI pattern should have correct module and class names."""
        assert "openai" in OPENAI_PATTERN.module_names
        assert "OpenAI" in OPENAI_PATTERN.client_classes
        assert OPENAI_PATTERN.name == "OpenAI"
        assert len(OPENAI_PATTERN.chat_methods) > 0

    def test_gemini_pattern(self) -> None:
        """Gemini pattern should have correct module and class names."""
        assert any("genai" in m for m in GEMINI_PATTERN.module_names)
        assert "GenerativeModel" in GEMINI_PATTERN.client_classes
        assert GEMINI_PATTERN.name == "Google Gemini"

    def test_anthropic_pattern(self) -> None:
        """Anthropic pattern should have correct module and class names."""
        assert "anthropic" in ANTHROPIC_PATTERN.module_names
        assert "Anthropic" in ANTHROPIC_PATTERN.client_classes
        assert ANTHROPIC_PATTERN.name == "Anthropic Claude"

    def test_all_modules_collected(self) -> None:
        """ALL_LLM_MODULES should contain modules from all providers."""
        assert "openai" in ALL_LLM_MODULES
        assert "anthropic" in ALL_LLM_MODULES

    def test_all_clients_collected(self) -> None:
        """ALL_CLIENT_CLASSES should contain classes from all providers."""
        assert "OpenAI" in ALL_CLIENT_CLASSES
        assert "Anthropic" in ALL_CLIENT_CLASSES
        assert "GenerativeModel" in ALL_CLIENT_CLASSES


class TestAPIKeyPatterns:
    """Tests for API key regex patterns."""

    def test_patterns_exist(self) -> None:
        """Multiple API key patterns should be defined."""
        assert len(API_KEY_PATTERNS) >= 3

    def test_openai_pattern_matches(self) -> None:
        """OpenAI API key pattern should match 'sk-' prefixed keys."""
        import re
        pattern = API_KEY_PATTERNS["OpenAI API Key"]
        assert re.search(pattern, "sk-abcdefghijklmnopqrstuvwxyz")

    def test_variable_names_exist(self) -> None:
        """API key variable names should include common patterns."""
        assert "api_key" in API_KEY_VARIABLE_NAMES
        assert "OPENAI_API_KEY" in API_KEY_VARIABLE_NAMES


class TestScanConfig:
    """Tests for ScanConfig dataclass."""

    def test_defaults(self) -> None:
        """Default config should have sensible values."""
        config = ScanConfig()
        assert config.target_path == "."
        assert config.verbose is False
        assert config.generate_json is False
        assert config.generate_html is False

    def test_custom_values(self) -> None:
        """Custom config values should override defaults."""
        config = ScanConfig(
            target_path="/project",
            verbose=True,
            generate_json=True,
        )
        assert config.target_path == "/project"
        assert config.verbose is True
        assert config.generate_json is True

    def test_exclude_dirs_default(self) -> None:
        """Default exclude dirs should include common patterns."""
        config = ScanConfig()
        assert "__pycache__" in config.exclude_dirs
        assert ".git" in config.exclude_dirs


class TestConfigConstants:
    """Tests for various configuration constants."""

    def test_sensitive_variables_exist(self) -> None:
        """Sensitive variable names set should be non-empty."""
        assert len(SENSITIVE_VARIABLE_NAMES) > 10
        assert "password" in SENSITIVE_VARIABLE_NAMES
        assert "ssn" in SENSITIVE_VARIABLE_NAMES

    def test_dangerous_sinks_exist(self) -> None:
        """Dangerous sinks should include eval and exec."""
        assert "eval" in DANGEROUS_SINKS
        assert "exec" in DANGEROUS_SINKS
        assert "subprocess" in DANGEROUS_SINKS

    def test_user_input_sources_exist(self) -> None:
        """User input sources should include input() and request.*."""
        assert "input" in USER_INPUT_SOURCES
