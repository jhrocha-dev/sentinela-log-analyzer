"""Geração e gravação segura de relatórios."""
import contextlib
import csv
import io
import json
import os
from pathlib import Path
import tempfile
from typing import Literal

from .models import Alert, Report, SuppressedAlert
from .text import escape_unsafe_chars

CsvField = Literal[
    "record_type", "rule", "severity", "title", "description", "source_ip",
    "source_ips", "system", "username", "accounts", "privileged_involved",
    "first_seen", "last_seen", "first_seen_utc", "last_seen_utc",
    "peak_window_first_seen", "peak_window_last_seen",
    "peak_window_first_seen_utc", "peak_window_last_seen_utc",
    "observed_count", "evidence_count", "evidence_total", "evidence_truncated",
    "evidence_sha256", "evidence_json", "suppression_id", "input_sha256",
    "ruleset_version", "report_metadata_json",
]
CSV_COLUMNS: tuple[CsvField, ...] = (
    "record_type", "rule", "severity", "title", "description", "source_ip",
    "source_ips", "system", "username", "accounts", "privileged_involved",
    "first_seen", "last_seen", "first_seen_utc", "last_seen_utc",
    "peak_window_first_seen", "peak_window_last_seen",
    "peak_window_first_seen_utc", "peak_window_last_seen_utc",
    "observed_count", "evidence_count", "evidence_total", "evidence_truncated",
    "evidence_sha256", "evidence_json", "suppression_id", "input_sha256",
    "ruleset_version", "report_metadata_json",
)


def safe_csv_value(value: str) -> str:
    """Neutraliza fórmulas e caracteres invisíveis em células de planilha."""
    value = escape_unsafe_chars(value)
    if value.lstrip(" ")[:1] in {"=", "+", "-", "@"}:
        return "'" + value
    return value


def _optional_csv_value(value: str | None) -> str:
    return "" if value is None else safe_csv_value(value)


def render_json(report: Report) -> str:
    output = json.dumps(report, ensure_ascii=False, indent=2)
    # json.dumps já escapa controles abaixo de U+0020 dentro das strings, então
    # todo "\n" restante é da indentação; os demais caracteres perigosos viram
    # escapes \uXXXX, que representam exatamente o mesmo valor JSON.
    return "\n".join(escape_unsafe_chars(line) for line in output.split("\n"))


def _alert_row(
    record_type: str, item: Alert, suppression_id: str = "",
) -> dict[CsvField, str | int]:
    return {
        "record_type": record_type,
        "rule": item["rule"],
        "severity": item["severity"],
        "title": safe_csv_value(item["title"]),
        "description": safe_csv_value(item["description"]),
        "source_ip": safe_csv_value(item["source_ip"]),
        "source_ips": safe_csv_value(
            json.dumps(item["source_ips"], ensure_ascii=False),
        ),
        "system": _optional_csv_value(item["system"]),
        "username": _optional_csv_value(item["username"]),
        "accounts": safe_csv_value(json.dumps(item["accounts"], ensure_ascii=False)),
        "privileged_involved": str(item["privileged_involved"]).lower(),
        "first_seen": safe_csv_value(item["first_seen"]),
        "last_seen": safe_csv_value(item["last_seen"]),
        "first_seen_utc": item["first_seen_utc"],
        "last_seen_utc": item["last_seen_utc"],
        "peak_window_first_seen": safe_csv_value(item["peak_window_first_seen"]),
        "peak_window_last_seen": safe_csv_value(item["peak_window_last_seen"]),
        "peak_window_first_seen_utc": item["peak_window_first_seen_utc"],
        "peak_window_last_seen_utc": item["peak_window_last_seen_utc"],
        "observed_count": item["observed_count"],
        "evidence_count": len(item["evidence"]),
        "evidence_total": item["evidence_total"],
        "evidence_truncated": str(item["evidence_truncated"]).lower(),
        "evidence_sha256": item["evidence_sha256"],
        "evidence_json": safe_csv_value(
            json.dumps(item["evidence"], ensure_ascii=False),
        ),
        "suppression_id": safe_csv_value(suppression_id),
    }


def render_csv(report: Report) -> str:
    stream = io.StringIO()
    writer = csv.DictWriter(stream, fieldnames=CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    metadata = report["metadata"]
    writer.writerow({
        "record_type": "metadata",
        "input_sha256": metadata["input_sha256"],
        "ruleset_version": metadata["ruleset_version"],
        "report_metadata_json": safe_csv_value(json.dumps(
            metadata, ensure_ascii=False, sort_keys=True,
        )),
    })
    for item in report["alerts"]:
        writer.writerow(_alert_row("alert", item))
    suppressed: SuppressedAlert
    for suppressed in report["suppressed_alerts"]:
        writer.writerow(_alert_row(
            "suppressed_alert", suppressed, suppressed["suppression_id"],
        ))
    return stream.getvalue().removesuffix("\n")


def write_atomic(path: Path, text: str) -> None:
    """Grava em arquivo temporário e substitui o destino de uma só vez.

    Se algo falhar no meio, o destino anterior permanece intacto e nenhum
    relatório parcial fica no disco.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}.", suffix=".tmp",
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary_name)
        raise


def hash_sidecar_path(path: Path) -> Path:
    return path.with_name(path.name + ".sha256")
