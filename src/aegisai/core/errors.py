class AegisError(Exception):
    """Base exception for expected user-facing framework errors."""


class ConfigurationError(AegisError):
    """Invalid or unsafe configuration."""


class SuiteError(AegisError):
    """Invalid test suite."""


class AdapterError(AegisError):
    """Model adapter failure."""


class BudgetExceeded(AdapterError):
    """Request or execution budget exhausted."""
