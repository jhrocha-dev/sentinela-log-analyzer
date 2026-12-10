"""Pseudonimização por HMAC-SHA256 (LGPD)."""
import hashlib
import hmac
from pathlib import Path

from .models import MIN_PSEUDONYM_KEY_BYTES, Event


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
    """Troca conta, IP e dispositivo por HMAC-SHA256, preservando correlações.

    Os campos internos _real_* continuam com os valores reais apenas para que
    as exceções da configuração funcionem; eles nunca vão para o relatório.
    """
    result: list[Event] = []
    for item in events:
        user = _pseudonym(key, "user", item["username_normalized"])
        source = _pseudonym(key, "ip", item["source_ip_normalized"])
        group = (
            source if item["source_group"] == item["source_ip_normalized"]
            else _pseudonym(key, "net", item["source_group"])
        )
        device = item["device"]
        result.append({
            **item,
            "username": user,
            "username_normalized": user,
            "source_ip": source,
            "source_ip_normalized": source,
            "source_group": group,
            "device": None if device is None else _pseudonym(key, "device", device),
        })
    return result
