"""Structured logging and CSV metrics for the fuzzer_llm pipeline."""

import csv
import json
import logging
import os
import tempfile
import threading
from pathlib import Path
from typing import Any, ClassVar


def configure_pipeline_logging(
    level: int = logging.INFO, run_log_file: Path | None = None
) -> logging.Logger:
    """Configure the fuzzer_llm pipeline logger with console and optional file output."""
    logger = logging.getLogger("fuzzer_llm")
    if not logger.handlers:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        logger.addHandler(console_handler)
    if run_log_file is not None:
        run_log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(run_log_file, encoding="utf-8")
        file_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        logger.addHandler(file_handler)
    logger.setLevel(level)
    return logger


def get_pipeline_logger(name: str = "fuzzer_llm") -> logging.Logger:
    """Get a child logger under the fuzzer_llm pipeline logger."""
    if name != "fuzzer_llm" and not name.startswith("fuzzer_llm."):
        name = f"fuzzer_llm.{name}"
    return logging.getLogger(name)


def log_structured_event(logger: logging.Logger, level: int, event: str, **fields: Any) -> None:
    """Log a structured JSON event with the given level and fields."""
    logger.log(level, json.dumps({"event": event, **fields}, default=str, sort_keys=True))


class RunMetricsCSVLogger:
    """Thread-safe CSV logger for pipeline run metrics."""

    DEFAULT_COLUMNS: ClassVar[list[str]] = [
        "target_id",
        "slug",
        "language",
        "status",
        "quality_tier",
        "strategy",
        "preflight_classification",
        "repair_attempts",
        "static_status",
        "error_count",
        "warning_count",
        "first_pass_clean",
        "static_checks_passed",
        "static_checks_failed",
        "static_checks_skipped",
        "cov_edges",
        "fuzz_runs",
        "has_target_bug",
        "has_harness_bug",
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
        "cost_usd",
        "duration_seconds",
        "reason",
    ]

    def __init__(self, csv_path: Path) -> None:
        self.csv_path = csv_path
        self._lock = threading.Lock()
        self._rows: dict[str, dict[str, str]] = {}
        self.csv_path.parent.mkdir(parents=True, exist_ok=True)
        if self.csv_path.exists():
            with open(self.csv_path, encoding="utf-8", newline="") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    target_id = row.get("target_id", "")
                    if target_id:
                        self._rows[target_id] = dict(row)

    def upsert_row(self, row: dict[str, Any]) -> None:
        """Insert or update a row keyed by target_id, writing atomically to disk."""
        if "target_id" not in row:
            raise ValueError("Row must contain 'target_id'")
        target_id = row["target_id"]
        with self._lock:
            merged = {**self._rows.get(target_id, {}), **row}
            normalized = {col: str(merged.get(col, "")) for col in self.DEFAULT_COLUMNS}
            self._rows[target_id] = normalized
            self._write_csv()

    def _write_csv(self) -> None:
        """Atomically write all rows to the CSV file."""
        fd, tmp_path = tempfile.mkstemp(dir=self.csv_path.parent, suffix=".csv")
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=self.DEFAULT_COLUMNS)
                writer.writeheader()
                for target_id in self._rows:
                    writer.writerow(self._rows[target_id])
            os.replace(tmp_path, self.csv_path)
        except Exception:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
            raise

    def get_rows(self) -> list[dict[str, str]]:
        """Return all rows as a list of dicts (thread-safe)."""
        with self._lock:
            return [dict(r) for r in self._rows.values()]