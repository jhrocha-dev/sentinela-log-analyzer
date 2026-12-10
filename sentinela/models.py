"""Tipos, constantes e catálogo de regras do Sentinela."""
from datetime import datetime, timezone
from typing import Literal, TypedDict

EventName = Literal[
    "login_failed", "login_success", "mfa_failed", "mfa_success",
]
RuleName = Literal[
    "AUTH-001", "AUTH-002", "AUTH-003", "AUTH-004", "AUTH-005", "AUTH-006",
    "AUTH-007", "AUTH-008", "AUTH-009", "AUTH-010", "AUTH-011",
]
Severity = Literal["medium", "high", "critical"]
AccountStatus = Literal["active", "disabled", "unknown"]
InputFormat = Literal["jsonl", "linux-auth", "windows-xml", "entra-json"]
INPUT_FORMATS: tuple[InputFormat, ...] = (
    "jsonl", "linux-auth", "windows-xml", "entra-json",
)


class Event(TypedDict):
    timestamp: str
    source_ip: str
    source_ip_normalized: str
    source_group: str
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
    # Valores reais, usados só para casar exceções da configuração; nunca vão
    # para o relatório (importante quando há pseudonimização).
    _real_ip: str
    _real_user: str


class EvidenceEvent(TypedDict):
    event_id: str
    source_line: int
    timestamp: str
    timestamp_utc: str
    source_ip: str
    source_ip_normalized: str
    source_group: str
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
    evidence_total: int
    evidence_truncated: bool
    evidence_sha256: str
    evidence: list[EvidenceEvent]


class SuppressedAlert(Alert):
    suppression_id: str
    suppression_reason: str


class ThresholdEpisode(TypedDict):
    events: list[Event]
    peak_window: list[Event]
    observed_count: int


class InputInfo(TypedDict):
    format: InputFormat
    records: int
    events: int
    skipped_irrelevant: int
    skipped_invalid: int


class ParseResult(TypedDict):
    events: list[Event]
    info: InputInfo


class ConfigInfo(TypedDict):
    file_name: str
    sha256: str


class SuppressionInfo(TypedDict):
    id: str
    reason: str
    rules: list[str]
    expires: str | None
    expired: bool
    matched_alerts: int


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
    suppressed_alerts: int


class RuleInfo(TypedDict):
    severity: Severity | Literal["variable"]
    description: str
    detection: str
    suppressible: bool


class ReportMetadata(TypedDict):
    schema_version: str
    tool_version: str
    ruleset_version: str
    source_file_name: str
    input_sha256: str
    input_size_bytes: int
    input: InputInfo | None
    config: ConfigInfo | None
    analysis_time_utc: str
    pseudonymized: bool
    thresholds: dict[str, int]
    suppressions: list[SuppressionInfo]
    rules: dict[str, RuleInfo]
    limitations: list[str]


class Report(TypedDict):
    metadata: ReportMetadata
    summary: ReportSummary
    alerts: list[Alert]
    suppressed_alerts: list[SuppressedAlert]


SCHEMA_VERSION = "1.3"
RULESET_VERSION = "2.1"
TOOL_VERSION = "0.5.0"

DEFAULT_MAX_BYTES = 200 * 1024 * 1024
MAX_CONFIG_BYTES = 1024 * 1024
MAX_LINE_CHARS = 64 * 1024
MAX_EVENTS = 5_000_000
MAX_REPEAT = 10_000
MAX_WINDOW_MINUTES = 30 * 24 * 60
MAX_THRESHOLD = 1_000_000
MAX_EVIDENCE_LIMIT = 1_000_000
MIN_PSEUDONYM_KEY_BYTES = 16
# Limites de data: protegem a aritmética de janelas contra OverflowError e
# descartam horários implausíveis para logs de autenticação.
MIN_EVENT_TIME = datetime(1970, 1, 1, tzinfo=timezone.utc)
MAX_EVENT_TIME = datetime(9999, 1, 1, tzinfo=timezone.utc)

EXIT_OK = 0
EXIT_ALERTS = 1
EXIT_INPUT_ERROR = 2
EXIT_UNEXPECTED_ERROR = 3
EXIT_INTERRUPTED = 130

# Parâmetros ajustáveis por linha de comando ou arquivo de configuração.
DEFAULT_SETTINGS: dict[str, int] = {
    "window_minutes": 10,
    "failure_threshold": 5,
    "spray_threshold": 5,
    "success_after_failures_threshold": 3,
    "mfa_failure_threshold": 5,
    "mfa_fatigue_threshold": 3,
    "distributed_threshold": 5,
    "future_tolerance_minutes": 5,
    "ipv6_prefix": 64,
    "max_evidence": 200,
}
SETTING_LIMITS: dict[str, tuple[int, int]] = {
    "window_minutes": (1, MAX_WINDOW_MINUTES),
    "failure_threshold": (1, MAX_THRESHOLD),
    "spray_threshold": (1, MAX_THRESHOLD),
    "success_after_failures_threshold": (1, MAX_THRESHOLD),
    "mfa_failure_threshold": (1, MAX_THRESHOLD),
    "mfa_fatigue_threshold": (1, MAX_THRESHOLD),
    "distributed_threshold": (1, MAX_THRESHOLD),
    "future_tolerance_minutes": (0, MAX_WINDOW_MINUTES),
    "ipv6_prefix": (32, 128),
    "max_evidence": (0, MAX_EVIDENCE_LIMIT),
}

SEVERITY_ORDER: dict[Severity, int] = {"medium": 1, "high": 2, "critical": 3}
ESCALATION: dict[Severity, Severity] = {
    "medium": "high", "high": "critical", "critical": "critical",
}
ESCALATING_RULES: frozenset[str] = frozenset({
    "AUTH-001", "AUTH-002", "AUTH-003", "AUTH-004", "AUTH-005", "AUTH-007",
    "AUTH-008", "AUTH-009",
})
# Regras de integridade do próprio log não podem ser silenciadas por exceção.
UNSUPPRESSIBLE_RULES: frozenset[str] = frozenset({"AUTH-010", "AUTH-011"})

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
        "suppressible": True,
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
        "suppressible": True,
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
        "suppressible": True,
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
        "suppressible": True,
    },
    "AUTH-005": {
        "severity": "medium",
        "description": "Várias falhas de MFA para a mesma conta, origem e sistema.",
        "detection": (
            "Falhas de MFA iguais ou acima de mfa_failure_threshold na janela "
            "por sistema." + _PRIVILEGE_DEPENDENT_SEVERITY
        ),
        "suppressible": True,
    },
    "AUTH-006": {
        "severity": "high",
        "description": "Login bem-sucedido de conta privilegiada sem MFA.",
        "detection": (
            "Evento login_success com privileged igual a true e mfa igual a "
            "false."
        ),
        "suppressible": True,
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
        "suppressible": True,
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
        "suppressible": True,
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
        "suppressible": True,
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
        "suppressible": False,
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
        "suppressible": False,
    },
}
