"""Leitura e validação de eventos de autenticação."""
from datetime import datetime, timedelta, timezone
import ipaddress
import os
from pathlib import Path
import re
import stat

from .converters import (
    Conversion, convert_entra_json, convert_linux_auth, convert_windows_xml,
)
from .models import (
    DEFAULT_MAX_BYTES, DEFAULT_SETTINGS, MAX_EVENT_TIME, MAX_EVENTS,
    MAX_LINE_CHARS, MIN_EVENT_TIME, AccountStatus, Event, EventName,
    InputFormat, ParseResult,
)
from .text import (
    check_json_strings, decode_text, is_json_object, load_json,
    normalize_username,
)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# Aceita o subconjunto comum de ISO 8601 de forma idêntica em todas as versões
# do Python (o fromisoformat do 3.10 é bem mais restrito que o do 3.11+).
_TIMESTAMP_RE = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2})"
    r"(?::(\d{2})(?:[.,](\d{1,9}))?)?"
    r"(?:([Zz])|([+-])(\d{2}):?(\d{2}))",
    re.ASCII,
)


def _optional_text(item: dict[str, object], key: str, where: str) -> str | None:
    value = item.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{where}: {key} deve ser um texto não vazio.")
    return value


def _optional_bool(item: dict[str, object], key: str, where: str) -> bool | None:
    value = item.get(key)
    if value is not None and not isinstance(value, bool):
        raise ValueError(f"{where}: {key} deve ser booleano.")
    return value


def parse_timestamp(timestamp: str, where: str) -> datetime:
    match = _TIMESTAMP_RE.fullmatch(timestamp.strip())
    if match is None:
        raise ValueError(
            f"{where}: timestamp ISO 8601 inválido; use, por exemplo, "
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
            f"{where}: timestamp com data, hora ou fuso inexistente."
        ) from exc
    if not MIN_EVENT_TIME <= event_time < MAX_EVENT_TIME:
        raise ValueError(
            f"{where}: timestamp fora do intervalo aceito "
            "(1970-01-01 a 9998-12-31 UTC)."
        )
    return event_time


def parse_source_ip(source_ip: str, where: str) -> IPAddress:
    """Valida o IP e converte IPv4 escrito como IPv6 (::ffff:a.b.c.d).

    Sem isso, o mesmo endereço em dois formatos contaria como duas origens e
    poderia ficar abaixo dos limiares das regras.
    """
    try:
        address = ipaddress.ip_address(source_ip.strip())
    except ValueError as exc:
        raise ValueError(
            f"{where}: source_ip não é um endereço IP válido."
        ) from exc
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def source_group(address: IPAddress, ipv6_prefix: int) -> str:
    """Chave de origem usada nas regras.

    Um IPv6 é agrupado pela sua rede (por padrão /64), porque quem controla
    uma /64 pode trocar de endereço a cada tentativa para fugir das regras.
    """
    if isinstance(address, ipaddress.IPv4Address) or ipv6_prefix >= 128:
        return str(address)
    network = ipaddress.IPv6Network((int(address), ipv6_prefix), strict=False)
    return str(network)


def event_from_item(
    item: dict[str, object], number: int, ipv6_prefix: int,
) -> Event:
    where = f"Linha {number}"
    if not {"timestamp", "source_ip", "username", "event"} <= item.keys():
        raise ValueError(
            f"{where}: são necessários timestamp, source_ip, username e event."
        )
    check_json_strings(item, where)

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
            f"{where}: event deve ser login_failed, login_success, "
            "mfa_failed ou mfa_success."
        )

    timestamp = _optional_text(item, "timestamp", where)
    source_ip = _optional_text(item, "source_ip", where)
    username = _optional_text(item, "username", where)
    if timestamp is None or source_ip is None or username is None:
        raise ValueError(
            f"{where}: timestamp, source_ip e username não podem ser nulos."
        )
    address = parse_source_ip(source_ip, where)
    username_normalized = normalize_username(username)
    if not username_normalized:
        raise ValueError(
            f"{where}: username contém apenas caracteres invisíveis."
        )
    event_time = parse_timestamp(timestamp, where)

    account_status_value = _optional_text(item, "account_status", where)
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
            f"{where}: account_status deve ser active, disabled ou unknown."
        )

    normalized_ip = str(address)
    return {
        "timestamp": timestamp,
        "source_ip": source_ip,
        "source_ip_normalized": normalized_ip,
        "source_group": source_group(address, ipv6_prefix),
        "username": username,
        "username_normalized": username_normalized,
        "event": event_name,
        "event_id": _optional_text(item, "event_id", where) or f"line:{number}",
        "source_line": number,
        "system": _optional_text(item, "system", where),
        "auth_method": _optional_text(item, "auth_method", where),
        "mfa": _optional_bool(item, "mfa", where),
        "device": _optional_text(item, "device", where),
        "account_status": account_status,
        "privileged": _optional_bool(item, "privileged", where),
        "_time": event_time,
        "_real_ip": normalized_ip,
        "_real_user": username_normalized,
    }


def _check_event_limit(count: int) -> None:
    if count > MAX_EVENTS:
        raise ValueError(
            f"A entrada gerou mais de {MAX_EVENTS} eventos; divida o arquivo."
        )


def _parse_jsonl(text: str, ipv6_prefix: int) -> ParseResult:
    events: list[Event] = []
    records = 0
    # split("\n") em vez de splitlines(): splitlines também quebra em
    # U+2028, \x0b, \x1c etc., que podem aparecer em strings JSON válidas.
    for number, raw_line in enumerate(text.split("\n"), 1):
        line = raw_line.removesuffix("\r")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        records += 1
        where = f"Linha {number}"
        if len(line) > MAX_LINE_CHARS:
            raise ValueError(
                f"{where}: excede o limite de {MAX_LINE_CHARS} caracteres."
            )
        item = load_json(line, where)
        if not is_json_object(item):
            raise ValueError(f"{where}: cada linha deve ser um objeto JSON.")
        events.append(event_from_item(item, number, ipv6_prefix))
        _check_event_limit(len(events))
    return {
        "events": events,
        "info": {
            "format": "jsonl",
            "records": records,
            "events": len(events),
            "skipped_irrelevant": 0,
            "skipped_invalid": 0,
        },
    }


def _from_conversion(
    conversion: Conversion, input_format: InputFormat, ipv6_prefix: int,
) -> ParseResult:
    _check_event_limit(len(conversion.records))
    events: list[Event] = []
    invalid = conversion.invalid
    for number, item in conversion.records:
        try:
            events.append(event_from_item(item, number, ipv6_prefix))
        except ValueError:
            # Em logs reais, um registro malformado não deve impedir a análise
            # do restante; ele é contado e informado no relatório.
            invalid += 1
    record_numbers = {number for number, _ in conversion.records}
    return {
        "events": events,
        "info": {
            "format": input_format,
            "records": len(record_numbers) + conversion.irrelevant
            + conversion.invalid,
            "events": len(events),
            "skipped_irrelevant": conversion.irrelevant,
            "skipped_invalid": invalid,
        },
    }


def parse_input(
    content: bytes,
    input_format: InputFormat = "jsonl",
    *,
    ipv6_prefix: int = DEFAULT_SETTINGS["ipv6_prefix"],
    syslog_year: int | None = None,
    syslog_utc_offset: str | None = None,
) -> ParseResult:
    text = decode_text(content)
    if input_format == "jsonl":
        result = _parse_jsonl(text, ipv6_prefix)
    elif input_format == "linux-auth":
        result = _from_conversion(
            convert_linux_auth(text, syslog_year, syslog_utc_offset),
            input_format, ipv6_prefix,
        )
    elif input_format == "windows-xml":
        result = _from_conversion(
            convert_windows_xml(text), input_format, ipv6_prefix,
        )
    elif input_format == "entra-json":
        result = _from_conversion(
            convert_entra_json(text), input_format, ipv6_prefix,
        )
    else:
        raise ValueError(f"formato de entrada desconhecido: {input_format}")
    result["events"].sort(key=lambda event: event["_time"])
    return result


def parse_events(
    content: bytes, ipv6_prefix: int = DEFAULT_SETTINGS["ipv6_prefix"],
) -> list[Event]:
    """Lê eventos no formato JSON Lines do Sentinela."""
    return parse_input(content, "jsonl", ipv6_prefix=ipv6_prefix)["events"]


def read_input_bytes(path: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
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


def read_events(path: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> list[Event]:
    return parse_events(read_input_bytes(path, max_bytes))
