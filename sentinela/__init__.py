"""Sentinela: analisador offline de logs de autenticação para estudos de Blue Team.

Uso como biblioteca::

    from pathlib import Path
    from sentinela import analyze, parse_input

    resultado = parse_input(Path("eventos.jsonl").read_bytes())
    relatorio = analyze(resultado["events"])
"""
from .cli import build_parser, main
from .config import Config, Suppression, load_config, parse_config
from .converters import convert_entra_json, convert_linux_auth, convert_windows_xml
from .models import (
    DEFAULT_SETTINGS, EXIT_ALERTS, EXIT_INPUT_ERROR, EXIT_INTERRUPTED, EXIT_OK,
    EXIT_UNEXPECTED_ERROR, RULES, RULESET_VERSION, SCHEMA_VERSION,
    TOOL_VERSION, Alert, Event, Report, SuppressedAlert,
)
from .output import (
    hash_sidecar_path, render_csv, render_json, safe_csv_value, write_atomic,
)
from .parsing import parse_events, parse_input, read_events, read_input_bytes
from .privacy import load_pseudonym_key, pseudonymize_events
from .rules import analyze, threshold_windows
from .text import escape_unsafe_chars, has_unsafe_chars, normalize_username

__version__ = TOOL_VERSION
__all__ = [
    "DEFAULT_SETTINGS", "EXIT_ALERTS", "EXIT_INPUT_ERROR", "EXIT_INTERRUPTED",
    "EXIT_OK", "EXIT_UNEXPECTED_ERROR", "RULES", "RULESET_VERSION",
    "SCHEMA_VERSION", "TOOL_VERSION", "Alert", "Config", "Event", "Report",
    "SuppressedAlert", "Suppression", "__version__", "analyze", "build_parser",
    "convert_entra_json", "convert_linux_auth", "convert_windows_xml",
    "escape_unsafe_chars", "has_unsafe_chars", "hash_sidecar_path",
    "load_config", "load_pseudonym_key", "main", "normalize_username",
    "parse_config", "parse_events", "parse_input", "pseudonymize_events",
    "read_events", "read_input_bytes", "render_csv", "render_json",
    "safe_csv_value", "threshold_windows", "write_atomic",
]
