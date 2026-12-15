"""Django-specific integrations for ecsctx."""

from ecsctx.contrib.django.checks import validate_masking_config  # also registers the masking system check
from ecsctx.contrib.django.logging import (
    CELERY_LOGGERS,
    CELERY_LOGGERS_DEBUG,
    RQ_LOGGERS,
    RQ_LOGGERS_DEBUG,
    configure_structlog,
    get_logging_config,
    setup_logging,
)
from ecsctx.contrib.django.middleware import LoggingContextMiddleware
from ecsctx.contrib.django.processors import contextvars_injector

# api_logging wraps Django REST framework views and needs DRF, which a
# django-ninja service does not install: it is loaded on first use (__getattr__)
# so `import ecsctx.contrib.django` works without DRF. django-ninja services use
# ecsctx.contrib.django.ninja_logging, which is never imported from here: ninja
# reads Django settings on import, and settings.py imports this package.
#
# LogContextBinder is not imported here to avoid circular imports during Django setup.
# Import it explicitly: from ecsctx.contrib.django.context_binder import LogContextBinder

__all__ = [
    # Middleware
    "LoggingContextMiddleware",
    # Processors
    "contextvars_injector",
    # Logging config
    "get_logging_config",
    "setup_logging",
    "configure_structlog",
    # Logger presets
    "RQ_LOGGERS",
    "RQ_LOGGERS_DEBUG",
    "CELERY_LOGGERS",
    "CELERY_LOGGERS_DEBUG",
    # api_logging (DRF, `ecsctx[drf]`) is importable by name but not listed:
    # `import *` must work without DRF.
    # Masking validation
    "validate_masking_config",
]


def __getattr__(name):
    if name == "api_logging":
        try:
            from ecsctx.contrib.django.decorators import api_logging  # noqa: PLC0415
        except ImportError as err:
            if err.name is None or not err.name.startswith("rest_framework"):
                raise
            raise ImportError(
                "ecsctx.contrib.django.api_logging wraps Django REST framework views "
                "and needs it: install ecsctx[drf]. A django-ninja service logs its "
                "API with ecsctx.contrib.django.ninja_logging instead.",
                name=err.name,
            ) from err
        return api_logging
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
