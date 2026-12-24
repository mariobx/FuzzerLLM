from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from fuzzer_llm.ir.harness_spec import LanguageId

__all__ = [
    "CheckStatus",
    "StaticAuditReport",
    "StaticCheckStep",
    "ValidationIssue",
]

CheckStatus = Literal[
    "passed",
    "failed",
    "warning",
    "skipped_tool_missing",
]


class ValidationIssue(BaseModel):
    code: str
    message: str
    severity: Literal["error", "warning"] = "error"
    line: int = 0
    column: int = 0


class StaticCheckStep(BaseModel):
    name: str
    status: CheckStatus
    tool_used: str = "builtin"
    issues: list[ValidationIssue] = Field(default_factory=list)
    duration_ms: int = 0
    note: str = ""


class StaticAuditReport(BaseModel):
    language: LanguageId
    engine: str
    overall_status: Literal["CLEAN", "HARNESS_DEFECT", "WARNING_ONLY"]
    steps: list[StaticCheckStep] = Field(default_factory=list)
    api_calls: list[str] = Field(default_factory=list)
    calls_target: bool = False
    has_assertions: bool = False
    error_count: int = 0
    warning_count: int = 0
    skipped_count: int = 0

    def format_diagnostic(self) -> str:
        lines = []
        for step in self.steps:
            if step.status in ("failed", "warning"):
                lines.append(
                    f"[{step.name}] status={step.status} tool={step.tool_used}"
                )
                for issue in step.issues:
                    loc = (
                        f" line={issue.line} column={issue.column}"
                        if (issue.line or issue.column)
                        else ""
                    )
                    lines.append(f"    issue[{issue.code}] {issue.message}{loc}")
        summary = "\n".join(lines).strip()
        if not summary:
            return ""
        return f"STATIC AUDIT ({self.overall_status}):\n{summary}"
