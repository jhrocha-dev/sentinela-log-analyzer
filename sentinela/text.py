"""Tratamento de texto: decodificação, JSON seguro, Unicode e dados sensíveis."""
import codecs
import json
import re
from typing import TypeGuard
import unicodedata

_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})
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


class DuplicateJsonKeyError(ValueError):
    pass


def is_json_object(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict)


def decode_text(content: bytes) -> str:
    """Decodifica UTF-8 (com ou sem BOM) ou UTF-16 com BOM.

    O UTF-16 aparece quando a saída de um comando é redirecionada com ">" no
    Windows PowerShell 5.1.
    """
    try:
        if content.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            return content.decode("utf-16")
        return content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(
            "O arquivo não está codificado em UTF-8 nem em UTF-16 com BOM."
        ) from exc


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


def load_json(text: str, where: str) -> object:
    """json.loads estrito; erros viram ValueError com a localização dada."""
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except DuplicateJsonKeyError as exc:
        raise ValueError(
            f"{where}: chave JSON duplicada ({escape_unsafe_chars(str(exc))})."
        ) from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"{where}: JSON inválido ({exc.msg}).") from exc
    except RecursionError as exc:
        raise ValueError(
            f"{where}: JSON aninhado em profundidade excessiva."
        ) from exc
    except ValueError as exc:
        # Ex.: inteiro com mais dígitos que o limite de conversão do Python.
        raise ValueError(
            f"{where}: JSON inválido (valor fora dos limites aceitos)."
        ) from exc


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


def check_text(text: str, where: str) -> None:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"{where}: texto com caractere Unicode inválido (surrogate isolado)."
        ) from exc


def check_json_strings(item: dict[str, object], where: str) -> None:
    """Valida chaves e textos de todo o objeto, inclusive aninhados."""
    pending: list[object] = [item]
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            for key, value in current.items():
                check_text(key, where)
                normalized_key = "".join(
                    character for character in key.casefold()
                    if character.isalnum()
                )
                if any(
                    indicator in normalized_key
                    for indicator in _SENSITIVE_KEY_INDICATORS
                ):
                    raise ValueError(
                        f"{where}: remova o campo sensível "
                        f"{escape_unsafe_chars(repr(key))} dos logs."
                    )
                pending.append(value)
        elif isinstance(current, list):
            pending.extend(current)
        elif isinstance(current, str):
            check_text(current, where)
            for pattern in _SENSITIVE_VALUE_PATTERNS:
                if pattern.search(current):
                    raise ValueError(
                        f"{where}: um valor parece conter senha, token ou "
                        "chave; remova esse dado dos logs."
                    )
