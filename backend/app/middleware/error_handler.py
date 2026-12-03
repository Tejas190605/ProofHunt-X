"""Centralized exception handlers for FastAPI."""
import logging
from fastapi import Request, status
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from app.exceptions import ProofHuntException

logger = logging.getLogger("proofhuntx.errors")


def register_exception_handlers(app):
    """Register all custom and standard exception handlers to the FastAPI app."""

    @app.exception_handler(ProofHuntException)
    async def handle_proofhunt_exception(request: Request, exc: ProofHuntException):
        logger.warning(
            f"Handled application exception on {request.method} {request.url.path}: {exc.message}"
        )
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "success": False,
                "message": exc.message,
                "data": None,
                "errors": exc.errors or [exc.message],
            },
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(request: Request, exc: RequestValidationError):
        formatted_errors = []
        for err in exc.errors():
            loc = " -> ".join(str(l) for l in err.get("loc", []))
            formatted_errors.append(f"{loc}: {err.get('msg', 'Validation error')}")

        logger.warning(
            f"Validation failure on {request.method} {request.url.path}: {formatted_errors}"
        )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT if hasattr(status, "HTTP_422_UNPROCESSABLE_CONTENT") else 422,
            content={
                "success": False,
                "message": "Input validation failed. Please check your request parameters.",
                "data": None,
                "errors": formatted_errors,
            },
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(request: Request, exc: StarletteHTTPException):
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "success": False,
                "message": exc.detail if isinstance(exc.detail, str) else "HTTP error occurred",
                "data": None,
                "errors": [str(exc.detail)],
            },
        )

    @app.exception_handler(IntegrityError)
    async def handle_integrity_error(request: Request, exc: IntegrityError):
        logger.error(f"Database constraint error on {request.method} {request.url.path}: {str(exc.orig)}")
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "success": False,
                "message": "Database constraint violation. Entity may already exist or violates relation rules.",
                "data": None,
                "errors": ["Data conflict or relation integrity violation."],
            },
        )

    @app.exception_handler(SQLAlchemyError)
    async def handle_sqlalchemy_error(request: Request, exc: SQLAlchemyError):
        logger.error(f"Database error on {request.method} {request.url.path}: {str(exc)}")
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "success": False,
                "message": "A database operation error occurred.",
                "data": None,
                "errors": ["Internal database error."],
            },
        )

    @app.exception_handler(Exception)
    async def handle_generic_exception(request: Request, exc: Exception):
        logger.exception(f"Unhandled server exception on {request.method} {request.url.path}")
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "success": False,
                "message": "An unexpected internal server error occurred.",
                "data": None,
                "errors": ["Internal server error."],
            },
        )
