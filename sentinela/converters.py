"""Conversores de formatos de log reais para o modelo de eventos do Sentinela.

Cada conversor devolve registros no mesmo formato da entrada JSON Lines, que
depois passam pela mesma validação. Linhas que não são de autenticação são
contadas como irrelevantes; registros de autenticação malformados, como
inválidos. Nada é descartado em silêncio.
"""
from collections.abc import Iterator
import re
from typing import NamedTuple
from xml.etree import ElementTree

from .models import MAX_EVENTS, MAX_REPEAT
from .text import is_json_object, load_json


class Conversion(NamedTuple):
    records: list[tuple[int, dict[str, object]]]
    irrelevant: int
    invalid: int


# --- Linux: sshd em /var/log/auth.log, /var/log/secure ou journalctl -------

_MONTHS = {
    name: number for number, name in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1,
    )
}
_SSHD = r"(?P<host>\S+)\s+sshd(?:-session|-auth)?(?:\[\d+\])?:\s+(?P<message>.*)"
_ISO_SYSLOG_RE = re.compile(r"(?P<timestamp>\d{4}-\d{2}-\d{2}T\S+)\s+" + _SSHD)
_CLASSIC_SYSLOG_RE = re.compile(
    r"(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+" + _SSHD,
)
_REPEATED_RE = re.compile(
    r"message repeated (?P<count>\d+) times: \[\s*(?P<message>.*?)\s*\]"
)
_SSH_AUTH_RE = re.compile(
    r"(?P<result>Failed|Accepted) (?P<method>\S+) for "
    r"(?:invalid user )?(?P<user>.+?) from (?P<ip>[0-9A-Fa-f:.%]+)"
    r" port \d+"
)
_UTC_OFFSET_RE = re.compile(r"Z|[+-]\d{2}:\d{2}")


def convert_linux_auth(
    text: str, year: int | None, utc_offset: str | None,
) -> Conversion:
    """Converte mensagens do sshd (falha e sucesso de autenticação).

    Aceita o carimbo ISO do rsyslog/journalctl (com fuso) e o carimbo
    clássico "Oct 27 09:00:01", que não tem ano nem fuso: nesse caso,
    year e utc_offset são obrigatórios para não adivinhar o horário.
    """
    if utc_offset is not None and not _UTC_OFFSET_RE.fullmatch(utc_offset):
        raise ValueError("--syslog-utc-offset deve ser Z ou ±HH:MM, ex.: -03:00.")
    records: list[tuple[int, dict[str, object]]] = []
    irrelevant = 0
    invalid = 0
    for number, raw_line in enumerate(text.split("\n"), 1):
        line = raw_line.removesuffix("\r").strip()
        if not line:
            continue
        match = _ISO_SYSLOG_RE.fullmatch(line)
        timestamp: str | None
        if match is not None:
            timestamp = match["timestamp"]
        else:
            match = _CLASSIC_SYSLOG_RE.fullmatch(line)
            if match is None:
                irrelevant += 1
                continue
            timestamp = None
        message = match["message"]
        count = 1
        repeated = _REPEATED_RE.fullmatch(message)
        if repeated is not None:
            count = min(int(repeated["count"]), MAX_REPEAT)
            message = repeated["message"]
        auth = _SSH_AUTH_RE.match(message)
        if auth is None:
            irrelevant += 1
            continue
        if timestamp is None:
            if year is None or utc_offset is None:
                raise ValueError(
                    f"Linha {number}: o log usa data sem ano e sem fuso; "
                    "informe --syslog-year e --syslog-utc-offset."
                )
            month = _MONTHS.get(match["month"])
            if month is None:
                invalid += 1
                continue
            timestamp = (
                f"{year:04d}-{month:02d}-{int(match['day']):02d}"
                f"T{match['time']}{utc_offset}"
            )
        for copy in range(count):
            records.append((number, {
                "timestamp": timestamp,
                "source_ip": auth["ip"],
                "username": auth["user"],
                "event": (
                    "login_success" if auth["result"] == "Accepted"
                    else "login_failed"
                ),
                "event_id": (
                    f"line:{number}" if count == 1 else f"line:{number}:{copy + 1}"
                ),
                "system": f"ssh:{match['host']}",
                "auth_method": auth["method"],
            }))
        if len(records) > MAX_EVENTS:
            raise ValueError(
                f"A entrada gerou mais de {MAX_EVENTS} eventos; divida o arquivo."
            )
    return Conversion(records, irrelevant, invalid)


# --- Windows: eventos 4624/4625 exportados em XML --------------------------

_XML_DECLARATION_RE = re.compile(r"<\?xml[^>]*\?>")
_DISABLED_STATUS = "0xc0000072"
_SKIPPED_ACCOUNTS = {
    "system", "anonymous logon", "local service", "network service",
}
_SKIPPED_LOGON_TYPES = {"0", "4", "5"}  # sistema, batch e serviço


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _children(element: ElementTree.Element, name: str) -> Iterator[
    ElementTree.Element
]:
    return (child for child in element if _local_name(child.tag) == name)


def _child(
    element: ElementTree.Element, name: str,
) -> ElementTree.Element | None:
    return next(_children(element, name), None)


def convert_windows_xml(text: str) -> Conversion:
    """Converte eventos 4624 (sucesso) e 4625 (falha) do log Security.

    Entrada esperada: saída de
    wevtutil qe Security /q:"*[System[(EventID=4624 or EventID=4625)]]" /f:xml
    """
    lowered = text.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise ValueError(
            "XML com DOCTYPE ou ENTITY não é aceito (proteção contra "
            "expansão de entidades)."
        )
    body = _XML_DECLARATION_RE.sub("", text)
    try:
        # Seguro: sem DOCTYPE não há entidades para expandir.
        root = ElementTree.fromstring(f"<Events>{body}</Events>")  # noqa: S314
    except ElementTree.ParseError as exc:
        raise ValueError(f"XML inválido ({exc}).") from exc

    records: list[tuple[int, dict[str, object]]] = []
    irrelevant = 0
    invalid = 0
    for number, event in enumerate(_children(root, "Event"), 1):
        system_element = _child(event, "System")
        event_data = _child(event, "EventData")
        if system_element is None or event_data is None:
            invalid += 1
            continue
        event_id_element = _child(system_element, "EventID")
        event_id = (event_id_element.text or "").strip() if (
            event_id_element is not None
        ) else ""
        if event_id not in {"4624", "4625"}:
            irrelevant += 1
            continue
        data = {
            element.get("Name", ""): (element.text or "").strip()
            for element in _children(event_data, "Data")
        }
        user = data.get("TargetUserName", "")
        if (
            data.get("IpAddress", "-") in {"", "-"}
            or user.endswith("$")
            or user.casefold() in _SKIPPED_ACCOUNTS
            or user.upper().startswith(("DWM-", "UMFD-"))
            or data.get("LogonType", "") in _SKIPPED_LOGON_TYPES
        ):
            irrelevant += 1
            continue
        time_element = _child(system_element, "TimeCreated")
        computer_element = _child(system_element, "Computer")
        record_element = _child(system_element, "EventRecordID")
        computer = (
            (computer_element.text or "").strip()
            if computer_element is not None else ""
        ) or "desconhecido"
        domain = data.get("TargetDomainName", "")
        statuses = {
            data.get("Status", "").casefold(), data.get("SubStatus", "").casefold(),
        }
        elevated = data.get("ElevatedToken", "")
        item: dict[str, object] = {
            "timestamp": (
                time_element.get("SystemTime", "") if time_element is not None
                else ""
            ),
            "source_ip": data["IpAddress"],
            "username": f"{domain}\\{user}" if domain not in {"", "-"} else user,
            "event": "login_success" if event_id == "4624" else "login_failed",
            "event_id": (
                f"{computer}:{(record_element.text or '').strip()}"
                if record_element is not None else f"record:{number}"
            ),
            "system": f"windows:{computer}",
            "auth_method": data.get("AuthenticationPackageName") or None,
            "device": (
                data.get("WorkstationName")
                if data.get("WorkstationName", "-") not in {"", "-"} else None
            ),
            "account_status": "disabled" if _DISABLED_STATUS in statuses else None,
            # %%1842 = "Sim": token elevado, ou seja, sessão administrativa.
            "privileged": (
                True if elevated == "%%1842"
                else False if elevated == "%%1843" else None
            ),
        }
        records.append((number, item))
    return Conversion(records, irrelevant, invalid)


# --- Microsoft Entra ID (Azure AD): logs de entrada em JSON ---------------

_ENTRA_MFA_FAILED = {500121}
_ENTRA_DISABLED = {50057}
# Interrupções que pedem mais uma etapa ao usuário; não são falhas.
_ENTRA_INTERRUPTS = {50072, 50074, 50076, 50079, 50125, 50140}


def _entra_error_code(status: object) -> int | None:
    if not is_json_object(status):
        return None
    code = status.get("errorCode")
    if isinstance(code, bool):
        return None
    if isinstance(code, int):
        return code
    if isinstance(code, str) and code.isascii() and code.isdigit():
        return int(code)
    return None


def convert_entra_json(text: str) -> Conversion:
    """Converte logs de entrada do Entra ID exportados em JSON.

    Aceita a lista baixada no portal ou a resposta da Graph API
    (objeto com "value").
    """
    data = load_json(text, "Arquivo")
    value = data.get("value") if is_json_object(data) else data
    entries: list[object]
    if isinstance(value, list):
        entries = value
    else:
        raise ValueError(
            "O JSON do Entra ID deve ser uma lista de registros ou um objeto "
            "com a chave 'value'."
        )

    records: list[tuple[int, dict[str, object]]] = []
    irrelevant = 0
    invalid = 0
    for number, entry in enumerate(entries, 1):
        if not is_json_object(entry):
            invalid += 1
            continue
        code = _entra_error_code(entry.get("status"))
        if code is None:
            invalid += 1
            continue
        if code in _ENTRA_INTERRUPTS:
            irrelevant += 1
            continue
        device_detail = entry.get("deviceDetail")
        device = (
            device_detail.get("displayName") if is_json_object(device_detail)
            else None
        )
        base: dict[str, object] = {
            "timestamp": entry.get("createdDateTime"),
            "source_ip": entry.get("ipAddress"),
            "username": entry.get("userPrincipalName"),
            "event_id": entry.get("id"),
            # Um só sistema: spraying no Entra costuma variar o aplicativo.
            "system": "entra",
            "auth_method": entry.get("clientAppUsed") or None,
            "device": device or None,
        }
        multi_factor = entry.get("authenticationRequirement") == (
            "multiFactorAuthentication"
        )
        if code == 0:
            if multi_factor:
                records.append((number, {**base, "event": "mfa_success"}))
            records.append((number, {
                **base, "event": "login_success", "mfa": multi_factor,
            }))
        elif code in _ENTRA_MFA_FAILED:
            records.append((number, {**base, "event": "mfa_failed"}))
        else:
            records.append((number, {
                **base,
                "event": "login_failed",
                "account_status": "disabled" if code in _ENTRA_DISABLED else None,
            }))
    return Conversion(records, irrelevant, invalid)
