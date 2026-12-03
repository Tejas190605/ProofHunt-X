"""Centralized application exception classes."""
from typing import Optional, List, Dict, Any


class ProofHuntException(Exception):
    """Base exception for all application errors."""

    def __init__(
        self,
        message: str,
        status_code: int = 400,
        errors: Optional[List[str]] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.errors = errors or []
        self.details = details or {}


class EntityNotFoundException(ProofHuntException):
    """Raised when a requested resource does not exist."""

    def __init__(self, entity_name: str, entity_id: str):
        super().__init__(
            message=f"{entity_name} with identifier '{entity_id}' was not found.",
            status_code=404,
        )


class DuplicateEntityException(ProofHuntException):
    """Raised when creating an entity violates uniqueness."""

    def __init__(self, entity_name: str, conflict_field: str, conflict_value: str):
        super().__init__(
            message=f"{entity_name} with {conflict_field} '{conflict_value}' already exists.",
            status_code=409,
        )


class ValidationException(ProofHuntException):
    """Raised when business logic validation fails."""

    def __init__(self, message: str, errors: Optional[List[str]] = None, field: Optional[str] = None):
        err_list = list(errors) if errors else []
        if field:
            err_list.append(f"{field}: {message}")
        super().__init__(
            message=message,
            status_code=422,
            errors=err_list,
        )


class OperationForbiddenException(ProofHuntException):
    """Raised when an action violates system or scope constraints."""

    def __init__(self, message: str):
        super().__init__(
            message=message,
            status_code=403,
        )

