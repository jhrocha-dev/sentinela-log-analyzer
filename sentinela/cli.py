"""Interface de linha de comando."""
import argparse
from collections.abc import Callable
import contextlib
from datetime import datetime, timezone
import hashlib
import io
from pathlib import Path
import sys

from .config import EMPTY_CONFIG, Config, load_config
from .models import (
    DEFAULT_MAX_BYTES, DEFAULT_SETTINGS, EXIT_ALERTS, EXIT_INPUT_ERROR,
    EXIT_INTERRUPTED, EXIT_OK, EXIT_UNEXPECTED_ERROR, INPUT_FORMATS,
    SETTING_LIMITS, SEVERITY_ORDER, InputFormat, Severity,
)
from .output import hash_sidecar_path, render_csv, render_json, write_atomic
from .parsing import parse_input, read_input_bytes
from .privacy import load_pseudonym_key, pseudonymize_events
from .rules import analyze
from .text import escape_unsafe_chars

_SETTING_HELP = {
    "window_minutes": "Tamanho da janela móvel, em minutos.",
    "failure_threshold": "AUTH-001: falhas da mesma conta e origem.",
    "spray_threshold": "AUTH-002 e AUTH-008: contas distintas por origem.",
    "success_after_failures_threshold": "AUTH-003: falhas antes do sucesso.",
    "mfa_failure_threshold": "AUTH-005: falhas de MFA.",
    "mfa_fatigue_threshold": "AUTH-007: recusas de MFA antes da aprovação.",
    "distributed_threshold": "AUTH-009: origens distintas por conta.",
    "future_tolerance_minutes": "AUTH-010: tolerância para relógio adiantado.",
    "ipv6_prefix": "Agrupa origens IPv6 por esta rede (128 = endereço exato).",
    "max_evidence": "Evidências mantidas por alerta (0 = todas).",
}


def _bounded_int(minimum: int, maximum: int) -> Callable[[str], int]:
    def parse(text: str) -> int:
        try:
            value = int(text)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(
                f"{text!r} não é um número inteiro"
            ) from exc
        if not minimum <= value <= maximum:
            raise argparse.ArgumentTypeError(
                f"deve estar entre {minimum} e {maximum}"
            )
        return value
    return parse


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinela",
        description="Analisador defensivo de logs de autenticação.",
        epilog=(
            "Códigos de saída: 0 sucesso; 1 alertas na severidade de "
            "--fail-on; 2 entrada ou parâmetro inválido; 3 erro inesperado; "
            "130 interrompido."
        ),
    )
    parser.add_argument(
        "--input", required=True, type=Path, help="Arquivo de eventos.",
    )
    parser.add_argument(
        "--input-format", choices=INPUT_FORMATS, default="jsonl",
        help=(
            "jsonl (padrão), linux-auth (sshd), windows-xml (eventos "
            "4624/4625) ou entra-json (logs de entrada do Entra ID)."
        ),
    )
    parser.add_argument(
        "--syslog-year", type=_bounded_int(1970, 9998),
        help="linux-auth: ano das linhas no formato 'Oct 27 09:00:01'.",
    )
    parser.add_argument(
        "--syslog-utc-offset",
        help="linux-auth: fuso dessas linhas, ex.: -03:00 ou Z.",
    )
    parser.add_argument(
        "--config", type=Path,
        help="Arquivo JSON com limiares e exceções documentadas.",
    )
    parser.add_argument(
        "--output", type=Path,
        help="Arquivo de relatório; também gera <arquivo>.sha256.",
    )
    parser.add_argument(
        "--force", action="store_true",
        help="Permite sobrescrever um relatório existente.",
    )
    parser.add_argument("--format", choices=("json", "csv"), default="json")
    for name, (minimum, maximum) in SETTING_LIMITS.items():
        parser.add_argument(
            "--" + name.replace("_", "-"),
            dest=name,
            type=_bounded_int(minimum, maximum),
            default=None,
            help=f"{_SETTING_HELP[name]} Padrão: {DEFAULT_SETTINGS[name]}.",
        )
    parser.add_argument(
        "--max-bytes", type=_bounded_int(1, 2**40), default=DEFAULT_MAX_BYTES,
        help=f"Tamanho máximo da entrada (padrão: {DEFAULT_MAX_BYTES}).",
    )
    parser.add_argument(
        "--pseudonymize-key-file", type=Path,
        help=(
            "Arquivo com chave secreta (>= 16 bytes) para trocar conta, IP e "
            "dispositivo por HMAC-SHA256 no relatório."
        ),
    )
    parser.add_argument(
        "--fail-on", choices=tuple(SEVERITY_ORDER),
        help="Sai com código 1 se houver alerta desta severidade ou acima.",
    )
    return parser


def _check_output_paths(
    parser: argparse.ArgumentParser, args: argparse.Namespace,
) -> None:
    output: Path = args.output
    protected = [
        path for path in (args.input, args.pseudonymize_key_file, args.config)
        if path is not None
    ]
    for target in (output, hash_sidecar_path(output)):
        try:
            if target.is_dir():
                parser.error(f"{target} é um diretório")
            for source in protected:
                same_path = target.resolve() == source.resolve()
                same_file = (
                    target.exists() and source.exists() and target.samefile(source)
                )
                if same_path or same_file:
                    parser.error(
                        "o relatório não pode sobrescrever a entrada, a chave "
                        "nem a configuração"
                    )
            if target.exists() and not args.force:
                parser.error(f"{target} já existe; use --force para sobrescrever")
        except OSError as exc:
            parser.error(f"não foi possível verificar os arquivos: {exc}")


def resolve_settings(args: argparse.Namespace, config: Config) -> dict[str, int]:
    """Linha de comando > arquivo de configuração > padrão."""
    settings = dict(DEFAULT_SETTINGS)
    settings.update(config.settings)
    for name in DEFAULT_SETTINGS:
        value = getattr(args, name)
        if value is not None:
            settings[name] = value
    return settings


def _write_stdout(text: str) -> None:
    if isinstance(sys.stdout, io.TextIOWrapper):
        with contextlib.suppress(ValueError, OSError):
            sys.stdout.reconfigure(encoding="utf-8")
    print(text)


def _run(args: argparse.Namespace) -> int:
    config = EMPTY_CONFIG if args.config is None else load_config(args.config)
    settings = resolve_settings(args, config)
    content = read_input_bytes(args.input, args.max_bytes)
    input_format: InputFormat = args.input_format
    parsed = parse_input(
        content,
        input_format,
        ipv6_prefix=settings["ipv6_prefix"],
        syslog_year=args.syslog_year,
        syslog_utc_offset=args.syslog_utc_offset,
    )
    events = parsed["events"]
    pseudonymized = args.pseudonymize_key_file is not None
    if pseudonymized:
        events = pseudonymize_events(
            events, load_pseudonym_key(args.pseudonymize_key_file),
        )
    report = analyze(
        events,
        settings["window_minutes"],
        settings["failure_threshold"],
        settings["spray_threshold"],
        success_after_failures_threshold=settings[
            "success_after_failures_threshold"
        ],
        mfa_failure_threshold=settings["mfa_failure_threshold"],
        mfa_fatigue_threshold=settings["mfa_fatigue_threshold"],
        distributed_threshold=settings["distributed_threshold"],
        future_tolerance_minutes=settings["future_tolerance_minutes"],
        max_evidence=settings["max_evidence"],
        suppressions=config.suppressions,
        now=datetime.now(timezone.utc),
    )
    metadata = report["metadata"]
    metadata["source_file_name"] = args.input.name
    metadata["input_sha256"] = hashlib.sha256(content).hexdigest()
    metadata["input_size_bytes"] = len(content)
    metadata["input"] = parsed["info"]
    metadata["config"] = config.info
    metadata["pseudonymized"] = pseudonymized
    metadata["thresholds"]["ipv6_prefix"] = settings["ipv6_prefix"]
    if pseudonymized:
        metadata["limitations"].append(
            "A pseudonimização só protege identidades enquanto a chave "
            "permanecer em sigilo."
        )
    if parsed["info"]["skipped_invalid"]:
        metadata["limitations"].append(
            f"{parsed['info']['skipped_invalid']} registro(s) de autenticação "
            "malformado(s) foram ignorados."
        )

    output = render_json(report) if args.format == "json" else render_csv(report)
    if args.output is None:
        _write_stdout(output)
    else:
        content_out = output + "\n"
        write_atomic(args.output, content_out)
        digest = hashlib.sha256(content_out.encode()).hexdigest()
        write_atomic(
            hash_sidecar_path(args.output), f"{digest}  {args.output.name}\n",
        )

    if args.fail_on is not None:
        level: Severity = args.fail_on
        if any(
            SEVERITY_ORDER[alert["severity"]] >= SEVERITY_ORDER[level]
            for alert in report["alerts"]
        ):
            return EXIT_ALERTS
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.output is not None:
        _check_output_paths(parser, args)
    try:
        return _run(args)
    except KeyboardInterrupt:
        print("Interrompido pelo usuário.", file=sys.stderr)
        return EXIT_INTERRUPTED
    except (ValueError, OSError) as exc:
        print(f"Erro: {escape_unsafe_chars(str(exc))}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    except Exception as exc:  # última barreira contra traceback
        print(
            f"Erro inesperado ({type(exc).__name__}). Nenhum relatório foi "
            "gravado; verifique a entrada e reporte o problema.",
            file=sys.stderr,
        )
        return EXIT_UNEXPECTED_ERROR
