"""Arquivo de configuração: limiares e exceções (supressões) documentadas."""
from dataclasses import dataclass
from datetime import date, datetime
import hashlib
import ipaddress
from pathlib import Path

from .models import (
    DEFAULT_SETTINGS, MAX_CONFIG_BYTES, RULES, SETTING_LIMITS,
    UNSUPPRESSIBLE_RULES, ConfigInfo, Event,
)
from .text import check_text, decode_text, is_json_object, load_json, normalize_username

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_TOP_LEVEL_KEYS = {"settings", "suppressions"}
_SUPPRESSION_KEYS = {
    "id", "reason", "rules", "source_networks", "usernames", "systems",
    "expires",
}


@dataclass(frozen=True)
class Suppression:
    """Exceção aprovada: silencia alertas cujas evidências casam por inteiro.

    Todos os eventos do alerta precisam satisfazer todos os critérios
    informados. Assim, uma exceção para um scanner não esconde um ataque
    real que se misture à mesma janela.
    """

    id: str
    reason: str
    rules: frozenset[str]
    networks: tuple[IPNetwork, ...]
    usernames: frozenset[str]
    systems: frozenset[str]
    expires: date | None

    def is_expired(self, now: datetime) -> bool:
        return self.expires is not None and now.date() > self.expires

    def matches(self, rule: str, items: list[Event]) -> bool:
        if rule in UNSUPPRESSIBLE_RULES:
            return False
        if self.rules and rule not in self.rules:
            return False
        for item in items:
            if self.systems and item["system"] not in self.systems:
                return False
            if self.usernames and item["_real_user"] not in self.usernames:
                return False
            if self.networks:
                address = ipaddress.ip_address(item["_real_ip"])
                if not any(address in network for network in self.networks):
                    return False
        return True


@dataclass(frozen=True)
class Config:
    settings: dict[str, int]
    suppressions: tuple[Suppression, ...]
    info: ConfigInfo | None


EMPTY_CONFIG = Config(settings={}, suppressions=(), info=None)


def _string_list(value: object, where: str) -> list[str]:
    if not isinstance(value, list) or not all(
        isinstance(element, str) and element.strip() for element in value
    ):
        raise ValueError(f"{where} deve ser uma lista de textos não vazios.")
    result: list[str] = []
    for element in value:
        check_text(element, where)
        result.append(element)
    return result


def _parse_settings(value: object) -> dict[str, int]:
    if not is_json_object(value):
        raise ValueError("Configuração: settings deve ser um objeto.")
    settings: dict[str, int] = {}
    for name, setting in value.items():
        if name not in DEFAULT_SETTINGS:
            raise ValueError(
                f"Configuração: parâmetro desconhecido em settings: {name!r}."
            )
        minimum, maximum = SETTING_LIMITS[name]
        if (
            isinstance(setting, bool) or not isinstance(setting, int)
            or not minimum <= setting <= maximum
        ):
            raise ValueError(
                f"Configuração: settings.{name} deve ser um inteiro entre "
                f"{minimum} e {maximum}."
            )
        settings[name] = setting
    return settings


def _parse_suppression(value: object, index: int) -> Suppression:
    where = f"Configuração: suppressions[{index}]"
    if not is_json_object(value):
        raise ValueError(f"{where} deve ser um objeto.")
    unknown = value.keys() - _SUPPRESSION_KEYS
    if unknown:
        raise ValueError(f"{where}: campos desconhecidos {sorted(unknown)}.")
    identifier = value.get("id")
    reason = value.get("reason")
    if not isinstance(identifier, str) or not identifier.strip():
        raise ValueError(f"{where}: id é obrigatório.")
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError(
            f"{where}: reason é obrigatório (justificativa da exceção)."
        )
    check_text(identifier, where)
    check_text(reason, where)

    rules = _string_list(value.get("rules", []), f"{where}.rules")
    for rule in rules:
        if rule not in RULES:
            raise ValueError(f"{where}: regra desconhecida {rule!r}.")
        if rule in UNSUPPRESSIBLE_RULES:
            raise ValueError(
                f"{where}: {rule} verifica a integridade do log e não pode "
                "ser suprimida."
            )
    networks: list[IPNetwork] = []
    for text in _string_list(
        value.get("source_networks", []), f"{where}.source_networks",
    ):
        try:
            networks.append(ipaddress.ip_network(text.strip(), strict=False))
        except ValueError as exc:
            raise ValueError(f"{where}: rede inválida {text!r}.") from exc
    usernames = frozenset(
        normalize_username(name)
        for name in _string_list(value.get("usernames", []), f"{where}.usernames")
    )
    systems = frozenset(
        _string_list(value.get("systems", []), f"{where}.systems"),
    )
    if not (networks or usernames or systems):
        raise ValueError(
            f"{where}: informe ao menos um critério (source_networks, "
            "usernames ou systems); exceção sem critério esconderia tudo."
        )

    expires_value = value.get("expires")
    expires: date | None = None
    if expires_value is not None:
        if not isinstance(expires_value, str):
            raise ValueError(f"{where}: expires deve ser uma data AAAA-MM-DD.")
        try:
            expires = date.fromisoformat(expires_value)
        except ValueError as exc:
            raise ValueError(
                f"{where}: expires deve ser uma data AAAA-MM-DD."
            ) from exc
    return Suppression(
        id=identifier.strip(),
        reason=reason.strip(),
        rules=frozenset(rules),
        networks=tuple(networks),
        usernames=usernames,
        systems=systems,
        expires=expires,
    )


def parse_config(content: bytes, file_name: str = "") -> Config:
    data = load_json(decode_text(content), "Configuração")
    if not is_json_object(data):
        raise ValueError("Configuração: o arquivo deve conter um objeto JSON.")
    unknown = data.keys() - _TOP_LEVEL_KEYS
    if unknown:
        raise ValueError(f"Configuração: campos desconhecidos {sorted(unknown)}.")
    settings = _parse_settings(data.get("settings", {}))
    raw_suppressions = data.get("suppressions", [])
    if not isinstance(raw_suppressions, list):
        raise ValueError("Configuração: suppressions deve ser uma lista.")
    suppressions = tuple(
        _parse_suppression(value, index)
        for index, value in enumerate(raw_suppressions)
    )
    identifiers = [suppression.id for suppression in suppressions]
    if len(identifiers) != len(set(identifiers)):
        raise ValueError("Configuração: ids de suppressions repetidos.")
    return Config(
        settings=settings,
        suppressions=suppressions,
        info={
            "file_name": file_name,
            "sha256": hashlib.sha256(content).hexdigest(),
        },
    )


def load_config(path: Path) -> Config:
    try:
        with path.open("rb") as stream:
            content = stream.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise ValueError(
            f"Não foi possível ler a configuração: {exc}"
        ) from exc
    if len(content) > MAX_CONFIG_BYTES:
        raise ValueError(
            f"A configuração excede o limite de {MAX_CONFIG_BYTES} bytes."
        )
    return parse_config(content, path.name)
