"""Application-specific exceptions."""


class FacetError(Exception):
    """Base class for expected FACET failures."""


class InputValidationError(FacetError):
    """Raised when an evidence inventory is invalid."""


class ArtifactVerificationError(FacetError):
    """Raised when a referenced artifact cannot be verified."""


class OutputError(FacetError):
    """Raised when a report cannot be written safely."""
