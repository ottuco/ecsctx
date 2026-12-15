"""
ecsctx - Context-aware structured logging with ECS compliance and distributed tracing.

This package provides framework-agnostic logging utilities:
- Automatic context injection (request_id, user_id, ip, trace_id)
- ECS-compliant output for Elasticsearch compatibility
- PII masking via tokenization
- W3C Trace Context support for distributed tracing

For Django integration, use ecsctx.contrib.django.
"""

from ecsctx.context import (
    LoggingContext,
    bind_logging_context,
    build_traceparent,
    get_logging_context,
    get_trace_id,
    logging_context,
    new_trace_id,
    reset_logging_context,
)
from ecsctx.ecs_validator import ecs_validator
from ecsctx.formatters import ECSFormatter
from ecsctx.masking import (
    MaskPIIFilter,
    install_maskers,
    mask_card_value,
    mask_secret,
    uninstall_maskers,
)
from ecsctx.pii import (
    PIIAccessDeniedError,
    configure_pii,
    configure_pii_from_env,
    protect,
    reveal,
    tokenize,
)
from ecsctx.pii import is_configured as pii_configured
from ecsctx.processors import (
    callsite_ecs_fields,
    configure_masking,
    configure_masking_from_env,
    configure_root_fields,
    configure_root_fields_from_env,
    contextvars_injector,
    mask_pan,
    mask_sensitive_data,
    error_ecs_fields,
    namespace_ecs_fields,
    normalize_payload_field,
    normalize_url_field,
    safe_tokenize,
)

__version__ = "0.19.0"

__all__ = [
    # Context
    "LoggingContext",
    "get_logging_context",
    "get_trace_id",
    "bind_logging_context",
    "reset_logging_context",
    "build_traceparent",
    "logging_context",
    "new_trace_id",
    # Formatters
    "ECSFormatter",
    # Processors
    "callsite_ecs_fields",
    "contextvars_injector",
    "mask_pan",
    "mask_sensitive_data",
    "error_ecs_fields",
    "namespace_ecs_fields",
    "normalize_payload_field",
    "normalize_url_field",
    "ecs_validator",
    # Masking
    "MaskPIIFilter",
    "install_maskers",
    "uninstall_maskers",
    "configure_masking",
    "configure_masking_from_env",
    "safe_tokenize",
    "mask_card_value",
    "mask_secret",
    # Root-fields config
    "configure_root_fields",
    "configure_root_fields_from_env",
    # PII
    "configure_pii",
    "configure_pii_from_env",
    "pii_configured",
    "tokenize",
    "protect",
    "reveal",
    "PIIAccessDeniedError",
    # Version
    "__version__",
]
