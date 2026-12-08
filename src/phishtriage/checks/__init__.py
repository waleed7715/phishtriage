"""Deterministic checks: ParsedEmail in, numbered Findings out."""

from phishtriage.checks.findings import Finding, Severity
from phishtriage.checks.runner import DEFAULT_CHECKS, Check, run_checks

__all__ = ["DEFAULT_CHECKS", "Check", "Finding", "Severity", "run_checks"]
