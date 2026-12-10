"""Sentinela: analisador offline de logs de autenticação para estudos de Blue Team."""
import argparse
from bisect import bisect_left, bisect_right
from collections.abc import Callable
import contextlib
import copy
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from typing import Literal, TypeGuard, TypedDict
import unicodedata


EventName = Literal[
    "login_failed", "login_success", "mfa_failed", "mfa_success",
]
RuleName = Literal[
    "AUTH-001", "AUTH-002", "AUTH-003", "AUTH-004", "AUTH-005", "AUTH-006",
    "AUTH-007", "AUTH-008", "AUTH-009", "AUTH-010", "AUTH-011",
]
Severity = Literal["medium", "high", "critical"]
AccountStatus = Literal["active", "disabled", "unknown"]
CsvField = Literal[
    "record_type", "rule", "severity", "title", "description", "source_ip",
    "source_ips", "username", "accounts", "privileged_involved", "first_seen",
    "last_seen", "first_seen_utc", "last_seen_utc", "peak_window_first_seen",
    "peak_window_last_seen", "peak_window_first_seen_utc",
    "peak_window_last_seen_utc", "system", "observed_count", "evidence_count",
    "evidence_json", "input_sha256", "ruleset_version", "report_metadata_json",
]


class Event(TypedDict):
    timestamp: str
    source_ip: str
    source_ip_normalized: str
    username: str
    username_normalized: str
    event: EventName
    event_id: str
    source_line: int
    system: str | None
    auth_method: str | None
    mfa: bool | None
    device: str | None
    account_status: AccountStatus | None
    privileged: bool | None
    _time: datetime


class EvidenceEvent(TypedDict):
    event_id: str
    source_line: int
    timestamp: str
    timestamp_utc: str
    source_ip: str
    source_ip_normalized: str
    username: str
    username_normalized: str
    event: EventName
    system: str | None
    auth_method: str | None
    mfa: bool | None
    device: str | None
    account_status: str | None
    privileged: bool | None


class Alert(TypedDict):
    rule: RuleName
    severity: Severity
    title: str
    description: str
    source_ip: str
    source_ips: list[str]
    system: str | None
    username: str | None
    accounts: list[str]
    privileged_involved: bool
    first_seen: str
    last_seen: str
    first_seen_utc: str
    last_seen_utc: str
    peak_window_first_seen: str
    peak_window_last_seen: str
    peak_window_first_seen_utc: str
    peak_window_last_seen_utc: str
    observed_count: int
    evidence: list[EvidenceEvent]


class ThresholdEpisode(TypedDict):
    events: list[Event]
    peak_window: list[Event]
    observed_count: int


class ReportSummary(TypedDict):
    total_events: int
    failed_logins: int
    successful_logins: int
    mfa_failures: int
    mfa_successes: int
    disabled_account_attempts: int
    privileged_events: int
    future_events: int
    unsafe_text_events: int
    alerts: int


class RuleInfo(TypedDict):
    severity: Severity | Literal["variable"]
    description: str
    detection: str


class ReportMetadata(TypedDict):
    schema_version: str
    tool_version: str
    ruleset_version: str
    source_file_name: str
    input_sha256: str
    input_size_bytes: int
    analysis_time_utc: str
    pseudonymized: bool
    thresholds: dict[str, int]
    rules: dict[str, RuleInfo]
    limitations: list[str]


class Report(TypedDict):
    metadata: ReportMetadata
    summary: ReportSummary
    alerts: list[Alert]


class DuplicateJsonKeyError(ValueError):
    pass


SCHEMA_VERSION = "1.2"
RULESET_VERSION = "2.0"
TOOL_VERSION = "0.4.0"

DEFAULT_MAX_BYTES = 200 * 1024 * 1024
MAX_LINE_CHARS = 64 * 1024
MAX_WINDOW_MINUTES = 30 * 24 * 60
MAX_THRESHOLD = 1_000_000
MIN_PSEUDONYM_KEY_BYTES = 16
# Limites de data: protegem a aritmética de janelas contra OverflowError e
# descartam horários implausíveis para logs de autenticação.
MIN_EVENT_TIME = datetime(1970, 1, 1, tzinfo=timezone.utc)
MAX_EVENT_TIME = datetime(9999, 1, 1, tzinfo=timezone.utc)

EXIT_OK = 0
EXIT_INPUT_ERROR = 2
EXIT_UNEXPECTED_ERROR = 3
EXIT_INTERRUPTED = 130

_PRIVILEGE_DEPENDENT_SEVERITY = (
    " Se a evidência envolver conta privilegiada, a severidade sobe um nível."
)
RULES: dict[str, RuleInfo] = {
    "AUTH-001": {
        "severity": "medium",
        "description": (
            "Várias falhas de login para a mesma conta, origem e sistema."
        ),
        "detection": (
            "Falhas iguais ou acima de failure_threshold na janela por sistema."
            + _PRIVILEGE_DEPENDENT_SEVERITY
        ),
    },
    "AUTH-002": {
        "severity": "high",
        "description": (
            "Uma origem tentou autenticar-se em várias contas de um sistema."
        ),
        "detection": (
            "Contas distintas iguais ou acima de spray_threshold na janela "
            "por sistema." + _PRIVILEGE_DEPENDENT_SEVERITY
        ),
    },
    "AUTH-003": {
        "severity": "high",
        "description": (
            "Login bem-sucedido após falhas recentes para a mesma conta, "
            "origem e sistema."
        ),
        "detection": (
            "Falhas iguais ou acima de success_after_failures_threshold na "
            "janela, no mesmo sistema." + _PRIVILEGE_DEPENDENT_SEVERITY
        ),
    },
    "AUTH-004": {
        "severity": "variable",
        "description": (
            "Tentativa de autenticação contra uma conta marcada como desativada."
        ),
        "detection": (
            "Tentativa de login: medium; login bem-sucedido: high; "
            "account_status igual a disabled." + _PRIVILEGE_DEPENDENT_SEVERITY
        ),
    },
    "AUTH-005": {
        "severity": "medium",
        "description": "Várias falhas de MFA para a mesma conta, origem e sistema.",
        "detection": (
            "Falhas de MFA iguais ou acima de mfa_failure_threshold na janela "
            "por sistema." + _PRIVILEGE_DEPENDENT_SEVERITY
        ),
    },
    "AUTH-006": {
        "severity": "high",
        "description": "Login bem-sucedido de conta privilegiada sem MFA.",
        "detection": (
            "Evento login_success com privileged igual a true e mfa igual a "
            "false."
        ),
    },
    "AUTH-007": {
        "severity": "high",
        "description": (
            "MFA aprovado após várias recusas (possível fadiga de MFA)."
        ),
        "detection": (
            "mfa_success precedido por falhas de MFA iguais ou acima de "
            "mfa_fatigue_threshold na janela, para a mesma conta e sistema, "
            "de qualquer origem." + _PRIVILEGE_DEPENDENT_SEVERITY
        ),
    },
    "AUTH-008": {
        "severity": "high",
        "description": (
            "Login bem-sucedido a partir de uma origem que acabou de tentar "
            "várias contas."
        ),
        "detection": (
            "login_success precedido, na janela, por falhas contra contas "
            "distintas iguais ou acima de spray_threshold, mesma origem e "
            "sistema." + _PRIVILEGE_DEPENDENT_SEVERITY
        ),
    },
    "AUTH-009": {
        "severity": "high",
        "description": (
            "Várias origens falharam contra a mesma conta (força bruta "
            "distribuída)."
        ),
        "detection": (
            "Origens distintas iguais ou acima de distributed_threshold na "
            "janela, mesma conta e sistema." + _PRIVILEGE_DEPENDENT_SEVERITY
        ),
    },
    "AUTH-010": {
        "severity": "medium",
        "description": (
            "Eventos com horário no futuro em relação ao momento da análise."
        ),
        "detection": (
            "Horário UTC maior que o horário da análise somado a "
            "future_tolerance_minutes; indica relógio dessincronizado ou "
            "log adulterado."
        ),
    },
    "AUTH-011": {
        "severity": "medium",
        "description": (
            "Campo de texto com caracteres de controle ou Unicode invisível."
        ),
        "detection": (
            "username, source_ip, system, device, auth_method ou event_id com "
            "caracteres das categorias Unicode Cc, Cf, Zl ou Zp (possível "
            "injeção em log ou evasão de detecção)."
        ),
    },
}
_ESCALATING_RULES: frozenset[str] = frozenset({
    "AUTH-001", "AUTH-002", "AUTH-003", "AUTH-004", "AUTH-005", "AUTH-007",
    "AUTH-008", "AUTH-009",
})
_ESCALATION: dict[Severity, Severity] = {
    "medium": "high", "high": "critical", "critical": "critical",
}

_SENSITIVE_KEY_INDICATORS = (
    "password", "passwd", "senha", "secret", "token", "cookie", "credential",
    "authorization", "bearer", "apikey", "privatekey", "signingkey",
    "encryptionkey",
)
_SENSITIVE_VALUE_PATTERNS = (
    # JWT
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.", re.ASCII),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", re.ASCII),
    # Chave de acesso AWS
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", re.ASCII),
    # Token do GitHub
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", re.ASCII),
    re.compile(r"\bbearer\s+[A-Za-z0-9._~+/-]{16,}", re.ASCII | re.IGNORECASE),
    re.compile(
        r"\b(?:password|passwd|pwd|senha|secret|token|api[_-]?key)\s*[=:]\s*\S",
        re.ASCII | re.IGNORECASE,
    ),
)
# Aceita o subconjunto comum de ISO 8601 de forma idêntica em todas as versões
# do Python (o fromisoformat do 3.10 é bem mais restrito que o do 3.11+).
_TIMESTAMP_RE = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2})"
    r"(?::(\d{2})(?:[.,](\d{1,9}))?)?"
    r"(?:([Zz])|([+-])(\d{2}):?(\d{2}))",
    re.ASCII,
)
_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})


def is_json_object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def _reject_duplicate_json_keys(
    pairs: list[tuple[str, object]],
) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateJsonKeyError(key)
        result[key] = value
    return result


def _reject_json_constant(name: str) -> object:
    raise ValueError(f"constante {name} não é JSON válido")


def _is_unsafe_char(character: str) -> bool:
    return unicodedata.category(character) in _UNSAFE_CATEGORIES


def has_unsafe_chars(text: str) -> bool:
    """Indica caracteres de controle, formatação invisível ou separadores."""
    return not text.isprintable() and any(map(_is_unsafe_char, text))


def escape_unsafe_chars(text: str) -> str:
    """Troca caracteres perigosos por escapes \\uXXXX visíveis.

    Dentro de uma string JSON o resultado é equivalente ao original; em texto
    puro (CSV, terminal) impede inversão de texto, sequências ANSI e
    caracteres invisíveis de enganar quem lê o relatório.
    """
    if text.isprintable():
        return text
    parts: list[str] = []
    for character in text:
        if not _is_unsafe_char(character):
            parts.append(character)
            continue
        code = ord(character)
        if code > 0xFFFF:
            code -= 0x10000
            parts.append(
                f"\\u{0xD800 + (code >> 10):04x}\\u{0xDC00 + (code & 0x3FF):04x}"
            )
        else:
            parts.append(f"\\u{code:04x}")
    return "".join(parts)


def normalize_username(username: str) -> str:
    """Forma canônica usada para agrupar contas.

    Evita que variações de caixa, largura (NFKC), espaços nas pontas ou
    caracteres invisíveis escondam ataques contra a mesma conta.
    """
    text = unicodedata.normalize("NFKC", username)
    text = "".join(
        character for character in text
        if unicodedata.category(character) != "Cf"
    )
    return text.strip().casefold()


def _check_json_strings(item: dict[str, object], line: int) -> None:
    """Valida chaves e textos de todo o objeto, inclusive aninhados."""
    pending: list[object] = [item]
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            for key, value in current.items():
                _check_text(key, line)
                normalized_key = "".join(
                    character for character in key.casefold()
                    if character.isalnum()
                )
                if any(
                    indicator in normalized_key
                    for indicator in _SENSITIVE_KEY_INDICATORS
                ):
                    raise ValueError(
                        f"Linha {line}: remova o campo sensível "
                        f"{escape_unsafe_chars(repr(key))} dos logs."
                    )
                pending.append(value)
        elif isinstance(current, list):
            pending.extend(current)
        elif isinstance(current, str):
            _check_text(current, line)
            for pattern in _SENSITIVE_VALUE_PATTERNS:
                if pattern.search(current):
                    raise ValueError(
                        f"Linha {line}: um valor parece conter senha, token ou "
                        "chave; remova esse dado dos logs."
                    )


def _check_text(text: str, line: int) -> None:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"Linha {line}: texto com caractere Unicode inválido (surrogate "
            "isolado)."
        ) from exc


def _optional_text(item: dict[str, object], key: str, line: int) -> str | None:
    value = item.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Linha {line}: {key} deve ser um texto não vazio.")
    return value


def _optional_bool(item: dict[str, object], key: str, line: int) -> bool | None:
    value = item.get(key)
    if value is not None and not isinstance(value, bool):
        raise ValueError(f"Linha {line}: {key} deve ser booleano.")
    return value


def _parse_timestamp(timestamp: str, line: int) -> datetime:
    match = _TIMESTAMP_RE.fullmatch(timestamp.strip())
    if match is None:
        raise ValueError(
            f"Linha {line}: timestamp ISO 8601 inválido; use, por exemplo, "
            "2026-10-27T09:00:00-03:00 ou 2026-10-27T12:00:00Z."
        )
    (
        year, month, day, hour, minute, second, fraction,
        zulu, sign, offset_hours, offset_minutes,
    ) = match.groups()
    try:
        if zulu:
            offset = timedelta(0)
        else:
            if int(offset_hours) > 23 or int(offset_minutes) > 59:
                raise ValueError("fuso horário fora do intervalo")
            offset = timedelta(
                hours=int(offset_hours), minutes=int(offset_minutes),
            )
            if sign == "-":
                offset = -offset
        local_time = datetime(
            int(year), int(month), int(day), int(hour), int(minute),
            int(second or 0), int((fraction or "0").ljust(6, "0")[:6]),
            tzinfo=timezone(offset),
        )
        event_time = local_time.astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise ValueError(
            f"Linha {line}: timestamp com data, hora ou fuso inexistente."
        ) from exc
    if not MIN_EVENT_TIME <= event_time < MAX_EVENT_TIME:
        raise ValueError(
            f"Linha {line}: timestamp fora do intervalo aceito "
            "(1970-01-01 a 9998-12-31 UTC)."
        )
    return event_time


def _load_json_line(line: str, number: int) -> dict[str, object]:
    if len(line) > MAX_LINE_CHARS:
        raise ValueError(
            f"Linha {number}: excede o limite de {MAX_LINE_CHARS} caracteres."
        )
    try:
        item: object = json.loads(
            line,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except DuplicateJsonKeyError as exc:
        raise ValueError(
            f"Linha {number}: chave JSON duplicada "
            f"({escape_unsafe_chars(str(exc))})."
        ) from exc
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Linha {number}: JSON inválido ({exc.msg})."
        ) from exc
    except RecursionError as exc:
        raise ValueError(
            f"Linha {number}: JSON aninhado em profundidade excessiva."
        ) from exc
    except ValueError as exc:
        # Ex.: inteiro com mais dígitos que o limite de conversão do Python.
        raise ValueError(
            f"Linha {number}: JSON inválido (valor fora dos limites aceitos)."
        ) from exc
    if not is_json_object(item):
        raise ValueError(f"Linha {number}: cada linha deve ser um objeto JSON.")
    return item


def _parse_line(line: str, number: int) -> Event:
    item = _load_json_line(line, number)
    if not {"timestamp", "source_ip", "username", "event"} <= item.keys():
        raise ValueError(
            f"Linha {number}: são necessários timestamp, source_ip, "
            "username e event."
        )
    _check_json_strings(item, number)

    raw_event = item["event"]
    if raw_event == "login_failed":
        event_name: EventName = "login_failed"
    elif raw_event == "login_success":
        event_name = "login_success"
    elif raw_event == "mfa_failed":
        event_name = "mfa_failed"
    elif raw_event == "mfa_success":
        event_name = "mfa_success"
    else:
        raise ValueError(
            f"Linha {number}: event deve ser login_failed, login_success, "
            "mfa_failed ou mfa_success."
        )

    timestamp = _optional_text(item, "timestamp", number)
    source_ip = _optional_text(item, "source_ip", number)
    username = _optional_text(item, "username", number)
    if timestamp is None or source_ip is None or username is None:
        raise ValueError(
            f"Linha {number}: timestamp, source_ip e username não podem ser "
            "nulos."
        )
    try:
        normalized_ip = str(ipaddress.ip_address(source_ip.strip()))
    except ValueError as exc:
        raise ValueError(
            f"Linha {number}: source_ip não é um endereço IP válido."
        ) from exc
    username_normalized = normalize_username(username)
    if not username_normalized:
        raise ValueError(
            f"Linha {number}: username contém apenas caracteres invisíveis."
        )
    event_time = _parse_timestamp(timestamp, number)

    account_status_value = _optional_text(item, "account_status", number)
    account_status: AccountStatus | None
    if account_status_value is None:
        account_status = None
    elif account_status_value == "active":
        account_status = "active"
    elif account_status_value == "disabled":
        account_status = "disabled"
    elif account_status_value == "unknown":
        account_status = "unknown"
    else:
        raise ValueError(
            f"Linha {number}: account_status deve ser active, disabled "
            "ou unknown."
        )

    return {
        "timestamp": timestamp,
        "source_ip": source_ip,
        "source_ip_normalized": normalized_ip,
        "username": username,
        "username_normalized": username_normalized,
        "event": event_name,
        "event_id": (
            _optional_text(item, "event_id", number) or f"line:{number}"
        ),
        "source_line": number,
        "system": _optional_text(item, "system", number),
        "auth_method": _optional_text(item, "auth_method", number),
        "mfa": _optional_bool(item, "mfa", number),
        "device": _optional_text(item, "device", number),
        "account_status": account_status,
        "privileged": _optional_bool(item, "privileged", number),
        "_time": event_time,
    }


def _read_input_bytes(path: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
    try:
        with path.open("rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError(
                    "O arquivo de entrada precisa ser um arquivo regular."
                )
            content = stream.read(max_bytes + 1)
    except OSError as exc:
        raise ValueError(f"Não foi possível abrir o arquivo: {exc}") from exc
    if len(content) > max_bytes:
        raise ValueError(
            f"O arquivo de entrada excede o limite de {max_bytes} bytes; "
            "ajuste --max-bytes se ele for confiável."
        )
    return content


def parse_events(content: bytes) -> list[Event]:
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(
            "O arquivo de entrada não está codificado em UTF-8."
        ) from exc

    events: list[Event] = []
    # split("\n") em vez de splitlines(): splitlines também quebra em
    # U+2028, \x0b, \x1c etc., que podem aparecer em strings JSON válidas.
    for number, raw_line in enumerate(text.split("\n"), 1):
        line = raw_line.removesuffix("\r")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        events.append(_parse_line(line, number))
    return sorted(events, key=lambda event: event["_time"])


def read_events(path: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> list[Event]:
    return parse_events(_read_input_bytes(path, max_bytes))


def read_events_with_hash(
    path: Path, max_bytes: int = DEFAULT_MAX_BYTES,
) -> tuple[list[Event], str, int]:
    content = _read_input_bytes(path, max_bytes)
    return parse_events(content), hashlib.sha256(content).hexdigest(), len(content)


def load_pseudonym_key(path: Path) -> bytes:
    try:
        key = path.read_bytes().strip()
    except OSError as exc:
        raise ValueError(
            f"Não foi possível ler a chave de pseudonimização: {exc}"
        ) from exc
    if len(key) < MIN_PSEUDONYM_KEY_BYTES:
        raise ValueError(
            "A chave de pseudonimização precisa ter pelo menos "
            f"{MIN_PSEUDONYM_KEY_BYTES} bytes."
        )
    return key


def _pseudonym(key: bytes, kind: str, value: str) -> str:
    digest = hmac.new(
        key, f"{kind}\0{value}".encode(), hashlib.sha256,
    ).hexdigest()
    return f"{kind}-{digest[:16]}"


def pseudonymize_events(events: list[Event], key: bytes) -> list[Event]:
    """Troca conta, IP e dispositivo por HMAC-SHA256, preservando correlações."""
    result: list[Event] = []
    for item in events:
        user = _pseudonym(key, "user", item["username_normalized"])
        source = _pseudonym(key, "ip", item["source_ip_normalized"])
        device = item["device"]
        result.append({
            **item,
            "username": user,
            "username_normalized": user,
            "source_ip": source,
            "source_ip_normalized": source,
            "device": None if device is None else _pseudonym(key, "device", device),
        })
    return result


def _utc_iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _evidence(item: Event) -> EvidenceEvent:
    return {
        "event_id": item["event_id"],
        "source_line": item["source_line"],
        "timestamp": item["timestamp"],
        "timestamp_utc": _utc_iso(item["_time"]),
        "source_ip": item["source_ip"],
        "source_ip_normalized": item["source_ip_normalized"],
        "username": item["username"],
        "username_normalized": item["username_normalized"],
        "event": item["event"],
        "system": item["system"],
        "auth_method": item["auth_method"],
        "mfa": item["mfa"],
        "device": item["device"],
        "account_status": item["account_status"],
        "privileged": item["privileged"],
    }


def threshold_windows(
    items: list[Event],
    minutes: int,
    limit: int,
    distinct_key: Callable[[Event], str] | None = None,
) -> list[ThresholdEpisode]:
    """Agrupa janelas móveis em que a medida atinge o limiar.

    Sem distinct_key, mede a quantidade de eventos; com distinct_key, a
    quantidade de valores distintos (contas, IPs...). Um evento pertence a no
    máximo um episódio.
    """
    episodes: list[ThresholdEpisode] = []
    episode_events: list[Event] = []
    peak_window: list[Event] = []
    peak_count = 0
    start = 0
    period = timedelta(minutes=minutes)
    distinct_counts: dict[str, int] = {}

    def drop_oldest() -> None:
        nonlocal start
        if distinct_key is not None:
            key = distinct_key(items[start])
            remaining = distinct_counts[key] - 1
            if remaining:
                distinct_counts[key] = remaining
            else:
                del distinct_counts[key]
        start += 1

    def close_episode() -> None:
        nonlocal episode_events, peak_window, peak_count
        episodes.append({
            "events": episode_events,
            "peak_window": peak_window,
            "observed_count": peak_count,
        })
        episode_events = []
        peak_window = []
        peak_count = 0

    for end, item in enumerate(items):
        if distinct_key is not None:
            key = distinct_key(item)
            distinct_counts[key] = distinct_counts.get(key, 0) + 1
        while item["_time"] - items[start]["_time"] > period:
            drop_oldest()
        measured = (
            len(distinct_counts) if distinct_key is not None else end - start + 1
        )
        if measured >= limit:
            if not episode_events:
                episode_events = items[start:end + 1]
                peak_window = items[start:end + 1]
                peak_count = measured
            else:
                episode_events.append(item)
                if measured > peak_count:
                    peak_window = items[start:end + 1]
                    peak_count = measured
        elif episode_events:
            close_episode()
            # Eventos já atribuídos ao episódio encerrado não contam para o
            # próximo, evitando evidência duplicada entre alertas.
            while start < end:
                drop_oldest()

    if episode_events:
        close_episode()
    return episodes


def _events_before(
    candidates: list[Event],
    candidate_times: list[datetime],
    reference: Event,
    minutes: int,
) -> list[Event]:
    """Eventos na janela que terminam no evento de referência (exclusive).

    Em horários idênticos, a ordem das linhas do arquivo decide.
    """
    reference_time = reference["_time"]
    first_index = bisect_left(
        candidate_times, reference_time - timedelta(minutes=minutes),
    )
    last_index = bisect_right(candidate_times, reference_time)
    return [
        candidate
        for candidate in candidates[first_index:last_index]
        if candidate["_time"] < reference_time
        or candidate["source_line"] < reference["source_line"]
    ]


def _alert(
    rule: RuleName,
    severity: Severity,
    title: str,
    items: list[Event],
    description: str,
    *,
    username: str | None,
    accounts: list[str] | None = None,
    source_ips: list[str] | None = None,
    source_ip: str | None = None,
    peak_window: list[Event] | None = None,
    observed_count: int | None = None,
) -> Alert:
    first = items[0]
    last = items[-1]
    window = peak_window if peak_window is not None else items
    privileged_involved = any(item["privileged"] is True for item in items)
    if privileged_involved and rule in _ESCALATING_RULES:
        severity = _ESCALATION[severity]
    return {
        "rule": rule,
        "severity": severity,
        "title": title,
        "description": description,
        "source_ip": (
            source_ip if source_ip is not None else last["source_ip_normalized"]
        ),
        "source_ips": source_ips or [],
        "system": last["system"],
        "username": username,
        "accounts": accounts or [],
        "privileged_involved": privileged_involved,
        "first_seen": first["timestamp"],
        "last_seen": last["timestamp"],
        "first_seen_utc": _utc_iso(first["_time"]),
        "last_seen_utc": _utc_iso(last["_time"]),
        "peak_window_first_seen": window[0]["timestamp"],
        "peak_window_last_seen": window[-1]["timestamp"],
        "peak_window_first_seen_utc": _utc_iso(window[0]["_time"]),
        "peak_window_last_seen_utc": _utc_iso(window[-1]["_time"]),
        "observed_count": (
            observed_count if observed_count is not None else len(items)
        ),
        "evidence": [_evidence(item) for item in items],
    }


def _unsafe_text_fields(item: Event) -> list[str]:
    """Campos de texto livre do evento com caracteres perigosos (AUTH-011)."""
    fields: dict[str, str | None] = {
        "username": item["username"],
        "source_ip": item["source_ip"],
        "system": item["system"],
        "device": item["device"],
        "auth_method": item["auth_method"],
        "event_id": item["event_id"],
    }
    return [
        name for name, value in fields.items()
        if value is not None and has_unsafe_chars(value)
    ]


def _account_key(item: Event) -> str:
    return item["username_normalized"]


def _source_key(item: Event) -> str:
    return item["source_ip_normalized"]


def _validate_parameters(
    minutes: int, thresholds: dict[str, int], future_tolerance_minutes: int,
) -> None:
    if not 1 <= minutes <= MAX_WINDOW_MINUTES:
        raise ValueError(
            f"minutos da janela devem estar entre 1 e {MAX_WINDOW_MINUTES}"
        )
    for name, value in thresholds.items():
        if not 1 <= value <= MAX_THRESHOLD:
            raise ValueError(
                f"limiares devem ser pelo menos 1 e no máximo {MAX_THRESHOLD} "
                f"({name}={value})"
            )
    if not 0 <= future_tolerance_minutes <= MAX_WINDOW_MINUTES:
        raise ValueError(
            "a tolerância para eventos no futuro deve estar entre 0 e "
            f"{MAX_WINDOW_MINUTES} minutos"
        )


def analyze(
    events: list[Event],
    minutes: int,
    failure_limit: int,
    spray_limit: int,
    *,
    success_after_failures_threshold: int = 3,
    mfa_failure_threshold: int = 5,
    mfa_fatigue_threshold: int = 3,
    distributed_threshold: int = 5,
    future_tolerance_minutes: int = 5,
    now: datetime | None = None,
) -> Report:
    thresholds = {
        "failure_threshold": failure_limit,
        "spray_threshold": spray_limit,
        "success_after_failures_threshold": success_after_failures_threshold,
        "mfa_failure_threshold": mfa_failure_threshold,
        "mfa_fatigue_threshold": mfa_fatigue_threshold,
        "distributed_threshold": distributed_threshold,
    }
    _validate_parameters(minutes, thresholds, future_tolerance_minutes)
    if now is None:
        now = datetime.now(timezone.utc)
    elif now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now precisa ter fuso horário")
    events = sorted(events, key=lambda item: item["_time"])

    by_principal: dict[tuple[str, str, str | None], list[Event]] = {}
    failed_by_source: dict[tuple[str, str | None], list[Event]] = {}
    failed_by_account: dict[tuple[str, str | None], list[Event]] = {}
    logins_by_source: dict[tuple[str, str | None], list[Event]] = {}
    mfa_by_account: dict[tuple[str, str | None], list[Event]] = {}
    mfa_failed_by_principal: dict[tuple[str, str, str | None], list[Event]] = {}
    disabled_attempts: list[Event] = []
    for item in events:
        system = item["system"]
        source = item["source_ip_normalized"]
        account = item["username_normalized"]
        by_principal.setdefault((source, account, system), []).append(item)
        if item["event"] in {"login_failed", "login_success"}:
            logins_by_source.setdefault((source, system), []).append(item)
            if item["account_status"] == "disabled":
                disabled_attempts.append(item)
        else:
            mfa_by_account.setdefault((account, system), []).append(item)
        if item["event"] == "login_failed":
            failed_by_source.setdefault((source, system), []).append(item)
            failed_by_account.setdefault((account, system), []).append(item)
        elif item["event"] == "mfa_failed":
            mfa_failed_by_principal.setdefault(
                (source, account, system), [],
            ).append(item)

    alerts: list[Alert] = []

    for (_, account, _), group in by_principal.items():
        login_failures = [item for item in group if item["event"] == "login_failed"]
        for episode in threshold_windows(login_failures, minutes, failure_limit):
            alerts.append(_alert(
                "AUTH-001", "medium", "Muitas falhas de autenticação",
                episode["events"],
                f"{episode['observed_count']} falhas para a conta {account} "
                f"em uma janela de até {minutes} minutos.",
                username=account,
                peak_window=episode["peak_window"],
                observed_count=episode["observed_count"],
            ))

    for group in failed_by_source.values():
        for episode in threshold_windows(
            group, minutes, spray_limit, _account_key,
        ):
            account_count = episode["observed_count"]
            alerts.append(_alert(
                "AUTH-002", "high", "Possível password spraying",
                episode["events"],
                f"Tentativas contra {account_count} contas diferentes em até "
                f"{minutes} minutos.",
                username=None,
                accounts=sorted(set(map(_account_key, episode["peak_window"]))),
                peak_window=episode["peak_window"],
                observed_count=account_count,
            ))

    for (_, account, _), group in by_principal.items():
        failures = [item for item in group if item["event"] == "login_failed"]
        failure_times = [item["_time"] for item in failures]
        for success in group:
            if success["event"] != "login_success":
                continue
            recent = _events_before(failures, failure_times, success, minutes)
            if len(recent) >= success_after_failures_threshold:
                alerts.append(_alert(
                    "AUTH-003", "high", "Login após várias falhas",
                    [*recent, success],
                    f"Login bem-sucedido após {len(recent)} falhas "
                    f"recentes em até {minutes} minutos.",
                    username=account,
                ))

    for item in disabled_attempts:
        is_success = item["event"] == "login_success"
        alerts.append(_alert(
            "AUTH-004",
            "high" if is_success else "medium",
            "Autenticação em conta desativada",
            [item],
            "Foi observado um login bem-sucedido em conta marcada como "
            "desativada." if is_success else
            "Foi observada uma tentativa de login em conta marcada como "
            "desativada.",
            username=item["username_normalized"],
        ))

    for (_, account, _), group in mfa_failed_by_principal.items():
        for episode in threshold_windows(group, minutes, mfa_failure_threshold):
            alerts.append(_alert(
                "AUTH-005", "medium", "Várias falhas de MFA",
                episode["events"],
                f"{episode['observed_count']} falhas de MFA para a conta "
                f"{account} em uma janela de até {minutes} minutos.",
                username=account,
                peak_window=episode["peak_window"],
                observed_count=episode["observed_count"],
            ))

    for item in events:
        if (
            item["event"] == "login_success"
            and item["privileged"] is True
            and item["mfa"] is False
        ):
            alerts.append(_alert(
                "AUTH-006", "high", "Conta privilegiada autenticada sem MFA",
                [item],
                "Login bem-sucedido de conta privilegiada sem segundo fator.",
                username=item["username_normalized"],
            ))

    for (account, _), group in mfa_by_account.items():
        mfa_failures = [item for item in group if item["event"] == "mfa_failed"]
        mfa_failure_times = [item["_time"] for item in mfa_failures]
        for success in group:
            if success["event"] != "mfa_success":
                continue
            recent = _events_before(
                mfa_failures, mfa_failure_times, success, minutes,
            )
            if len(recent) >= mfa_fatigue_threshold:
                alerts.append(_alert(
                    "AUTH-007", "high", "Possível fadiga de MFA",
                    [*recent, success],
                    f"MFA aprovado após {len(recent)} recusas em até "
                    f"{minutes} minutos.",
                    username=account,
                    source_ips=sorted(set(map(_source_key, [*recent, success]))),
                ))

    for group in logins_by_source.values():
        failures = [item for item in group if item["event"] == "login_failed"]
        failure_times = [item["_time"] for item in failures]
        for success in group:
            if success["event"] != "login_success":
                continue
            recent = _events_before(failures, failure_times, success, minutes)
            sprayed = sorted(set(map(_account_key, recent)))
            if len(sprayed) >= spray_limit:
                alerts.append(_alert(
                    "AUTH-008", "high", "Login após password spraying",
                    [*recent, success],
                    f"Login bem-sucedido na conta "
                    f"{success['username_normalized']} logo após tentativas "
                    f"contra {len(sprayed)} contas em até {minutes} minutos.",
                    username=success["username_normalized"],
                    accounts=sprayed,
                ))

    for (account, _), group in failed_by_account.items():
        for episode in threshold_windows(
            group, minutes, distributed_threshold, _source_key,
        ):
            source_count = episode["observed_count"]
            alerts.append(_alert(
                "AUTH-009", "high", "Possível força bruta distribuída",
                episode["events"],
                f"Falhas contra a conta {account} vindas de {source_count} "
                f"origens diferentes em até {minutes} minutos.",
                username=account,
                source_ip="",
                source_ips=sorted(set(map(_source_key, episode["peak_window"]))),
                peak_window=episode["peak_window"],
                observed_count=source_count,
            ))

    future_limit = now + timedelta(minutes=future_tolerance_minutes)
    future_events = [item for item in events if item["_time"] > future_limit]
    future_by_source: dict[tuple[str, str | None], list[Event]] = {}
    for item in future_events:
        future_by_source.setdefault(
            (item["source_ip_normalized"], item["system"]), [],
        ).append(item)
    for group in future_by_source.values():
        alerts.append(_alert(
            "AUTH-010", "medium", "Eventos com horário no futuro",
            group,
            f"{len(group)} evento(s) com horário posterior ao momento da "
            f"análise ({_utc_iso(now)}) mais {future_tolerance_minutes} "
            "minutos de tolerância.",
            username=None,
            accounts=sorted(set(map(_account_key, group))),
        ))

    unsafe_text_events = [item for item in events if _unsafe_text_fields(item)]
    for item in unsafe_text_events:
        fields = _unsafe_text_fields(item)
        alerts.append(_alert(
            "AUTH-011", "medium", "Caracteres suspeitos em campos do log",
            [item],
            "Caracteres de controle ou invisíveis nos campos: "
            f"{', '.join(fields)}.",
            username=item["username_normalized"],
        ))

    alerts.sort(key=lambda item: (
        datetime.fromisoformat(item["last_seen_utc"].replace("Z", "+00:00")),
        item["rule"],
        item["source_ip"],
        item["username"] or "",
    ))
    return {
        "metadata": {
            "schema_version": SCHEMA_VERSION,
            "tool_version": TOOL_VERSION,
            "ruleset_version": RULESET_VERSION,
            "source_file_name": "",
            "input_sha256": "",
            "input_size_bytes": 0,
            "analysis_time_utc": _utc_iso(now),
            "pseudonymized": False,
            "thresholds": {
                "window_minutes": minutes,
                **thresholds,
                "future_tolerance_minutes": future_tolerance_minutes,
            },
            "rules": copy.deepcopy(RULES),
            "limitations": [
                "Alertas são heurísticas e não confirmam comprometimento.",
                "Não há baseline para inferir atividade incomum de contas ou "
                "dispositivos.",
                "A precisão depende da qualidade e completude dos eventos "
                "fornecidos.",
                "O hash SHA-256 detecta alterações, mas não prova a origem nem "
                "a autenticidade do arquivo.",
            ],
        },
        "summary": {
            "total_events": len(events),
            "failed_logins": sum(
                item["event"] == "login_failed" for item in events
            ),
            "successful_logins": sum(
                item["event"] == "login_success" for item in events
            ),
            "mfa_failures": sum(item["event"] == "mfa_failed" for item in events),
            "mfa_successes": sum(
                item["event"] == "mfa_success" for item in events
            ),
            "disabled_account_attempts": len(disabled_attempts),
            "privileged_events": sum(
                item["privileged"] is True for item in events
            ),
            "future_events": len(future_events),
            "unsafe_text_events": len(unsafe_text_events),
            "alerts": len(alerts),
        },
        "alerts": alerts,
    }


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


def render_csv(report: Report) -> str:
    stream = io.StringIO()
    columns: tuple[CsvField, ...] = (
        "record_type", "rule", "severity", "title", "description",
        "source_ip", "source_ips", "system", "username", "accounts",
        "privileged_involved", "first_seen", "last_seen", "first_seen_utc",
        "last_seen_utc", "peak_window_first_seen", "peak_window_last_seen",
        "peak_window_first_seen_utc", "peak_window_last_seen_utc",
        "observed_count", "evidence_count", "evidence_json", "input_sha256",
        "ruleset_version", "report_metadata_json",
    )
    writer = csv.DictWriter(stream, fieldnames=columns, lineterminator="\n")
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
        writer.writerow({
            "record_type": "alert",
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
            "accounts": safe_csv_value(
                json.dumps(item["accounts"], ensure_ascii=False),
            ),
            "privileged_involved": str(item["privileged_involved"]).lower(),
            "first_seen": safe_csv_value(item["first_seen"]),
            "last_seen": safe_csv_value(item["last_seen"]),
            "first_seen_utc": item["first_seen_utc"],
            "last_seen_utc": item["last_seen_utc"],
            "peak_window_first_seen": safe_csv_value(
                item["peak_window_first_seen"],
            ),
            "peak_window_last_seen": safe_csv_value(
                item["peak_window_last_seen"],
            ),
            "peak_window_first_seen_utc": item["peak_window_first_seen_utc"],
            "peak_window_last_seen_utc": item["peak_window_last_seen_utc"],
            "observed_count": item["observed_count"],
            "evidence_count": len(item["evidence"]),
            "evidence_json": safe_csv_value(
                json.dumps(item["evidence"], ensure_ascii=False),
            ),
        })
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
        description="Analisador defensivo de logs de autenticação.",
        epilog=(
            "Códigos de saída: 0 sucesso; 2 entrada ou parâmetro inválido; "
            "3 erro inesperado; 130 interrompido."
        ),
    )
    threshold = _bounded_int(1, MAX_THRESHOLD)
    parser.add_argument(
        "--input", required=True, type=Path,
        help="Arquivo JSON Lines de eventos.",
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
    parser.add_argument(
        "--window-minutes", type=_bounded_int(1, MAX_WINDOW_MINUTES), default=10,
    )
    parser.add_argument("--failure-threshold", type=threshold, default=5)
    parser.add_argument("--spray-threshold", type=threshold, default=5)
    parser.add_argument(
        "--success-after-failures-threshold", type=threshold, default=3,
    )
    parser.add_argument("--mfa-failure-threshold", type=threshold, default=5)
    parser.add_argument("--mfa-fatigue-threshold", type=threshold, default=3)
    parser.add_argument("--distributed-threshold", type=threshold, default=5)
    parser.add_argument(
        "--future-tolerance-minutes",
        type=_bounded_int(0, MAX_WINDOW_MINUTES), default=5,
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
    return parser


def _check_output_paths(
    parser: argparse.ArgumentParser, args: argparse.Namespace,
) -> None:
    output: Path = args.output
    sidecar = hash_sidecar_path(output)
    protected = [args.input]
    if args.pseudonymize_key_file is not None:
        protected.append(args.pseudonymize_key_file)
    for target in (output, sidecar):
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
                        "o relatório não pode sobrescrever o arquivo de entrada "
                        "nem a chave"
                    )
            if target.exists() and not args.force:
                parser.error(
                    f"{target} já existe; use --force para sobrescrever"
                )
        except OSError as exc:
            parser.error(f"não foi possível verificar os arquivos: {exc}")


def _write_stdout(text: str) -> None:
    if isinstance(sys.stdout, io.TextIOWrapper):
        with contextlib.suppress(ValueError, OSError):
            sys.stdout.reconfigure(encoding="utf-8")
    print(text)


def _run(args: argparse.Namespace) -> int:
    events, input_sha256, input_size = read_events_with_hash(
        args.input, args.max_bytes,
    )
    pseudonymized = args.pseudonymize_key_file is not None
    if pseudonymized:
        events = pseudonymize_events(
            events, load_pseudonym_key(args.pseudonymize_key_file),
        )
    report = analyze(
        events,
        args.window_minutes,
        args.failure_threshold,
        args.spray_threshold,
        success_after_failures_threshold=args.success_after_failures_threshold,
        mfa_failure_threshold=args.mfa_failure_threshold,
        mfa_fatigue_threshold=args.mfa_fatigue_threshold,
        distributed_threshold=args.distributed_threshold,
        future_tolerance_minutes=args.future_tolerance_minutes,
        now=datetime.now(timezone.utc),
    )
    metadata = report["metadata"]
    metadata["source_file_name"] = args.input.name
    metadata["input_sha256"] = input_sha256
    metadata["input_size_bytes"] = input_size
    metadata["pseudonymized"] = pseudonymized
    if pseudonymized:
        metadata["limitations"].append(
            "A pseudonimização só protege identidades enquanto a chave "
            "permanecer em sigilo."
        )

    output = render_json(report) if args.format == "json" else render_csv(report)
    if args.output is None:
        _write_stdout(output)
        return EXIT_OK
    content = output + "\n"
    write_atomic(args.output, content)
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    write_atomic(
        hash_sidecar_path(args.output), f"{digest}  {args.output.name}\n",
    )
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


if __name__ == "__main__":
    raise SystemExit(main())
