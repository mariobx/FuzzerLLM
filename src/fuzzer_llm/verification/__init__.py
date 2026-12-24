"""Static verification of harness specs."""

from .regression_guard import RegressionAuditResult, audit_spec_regression
from .static_engine import verify_spec_statically

__all__ = ["RegressionAuditResult", "audit_spec_regression", "verify_spec_statically"]
