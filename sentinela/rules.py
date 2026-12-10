"""Regras de detecção AUTH-001 a AUTH-011."""
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Sequence
import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json

from .config import Suppression
from .models import (
    DEFAULT_SETTINGS, ESCALATING_RULES, ESCALATION, SETTING_LIMITS, Alert,
    Event, EvidenceEvent, Report, RuleName, Severity, SuppressedAlert,
    SuppressionInfo, ThresholdEpisode, SCHEMA_VERSION, RULESET_VERSION, RULES,
    TOOL_VERSION,
)
from .text import has_unsafe_chars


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
        "source_group": item["source_group"],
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
    quantidade de valores distintos (contas, origens...). Um evento pertence a
    no máximo um episódio.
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
    if privileged_involved and rule in ESCALATING_RULES:
        severity = ESCALATION[severity]
    evidence = [_evidence(item) for item in items]
    return {
        "rule": rule,
        "severity": severity,
        "title": title,
        "description": description,
        "source_ip": source_ip if source_ip is not None else last["source_group"],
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
        "evidence_total": len(evidence),
        "evidence_truncated": False,
        "evidence_sha256": hashlib.sha256(json.dumps(
            evidence, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        ).encode()).hexdigest(),
        "evidence": evidence,
    }


def _limit_evidence(alert: Alert, max_evidence: int) -> None:
    """Mantém o começo e o fim da evidência; o hash cobre a lista completa."""
    evidence = alert["evidence"]
    if max_evidence == 0 or len(evidence) <= max_evidence:
        return
    head = (max_evidence + 1) // 2
    tail = max_evidence - head
    alert["evidence"] = evidence[:head] + (evidence[-tail:] if tail else [])
    alert["evidence_truncated"] = True


def _account_key(item: Event) -> str:
    return item["username_normalized"]


def _source_key(item: Event) -> str:
    return item["source_group"]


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


def _validate_settings(settings: dict[str, int]) -> None:
    for name, value in settings.items():
        minimum, maximum = SETTING_LIMITS[name]
        if not minimum <= value <= maximum:
            if name == "window_minutes":
                raise ValueError(
                    f"minutos da janela devem estar entre {minimum} e {maximum}"
                )
            if name.endswith("_threshold"):
                raise ValueError(
                    f"limiares devem ser pelo menos {minimum} e no máximo "
                    f"{maximum} ({name}={value})"
                )
            raise ValueError(
                f"{name} deve estar entre {minimum} e {maximum} ({value})"
            )


def _sort_key(alert: Alert) -> tuple[datetime, str, str, str]:
    return (
        datetime.fromisoformat(alert["last_seen_utc"].replace("Z", "+00:00")),
        alert["rule"],
        alert["source_ip"],
        alert["username"] or "",
    )


def analyze(
    events: list[Event],
    minutes: int = DEFAULT_SETTINGS["window_minutes"],
    failure_limit: int = DEFAULT_SETTINGS["failure_threshold"],
    spray_limit: int = DEFAULT_SETTINGS["spray_threshold"],
    *,
    success_after_failures_threshold: int = (
        DEFAULT_SETTINGS["success_after_failures_threshold"]
    ),
    mfa_failure_threshold: int = DEFAULT_SETTINGS["mfa_failure_threshold"],
    mfa_fatigue_threshold: int = DEFAULT_SETTINGS["mfa_fatigue_threshold"],
    distributed_threshold: int = DEFAULT_SETTINGS["distributed_threshold"],
    future_tolerance_minutes: int = DEFAULT_SETTINGS["future_tolerance_minutes"],
    max_evidence: int = DEFAULT_SETTINGS["max_evidence"],
    suppressions: Sequence[Suppression] = (),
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
    _validate_settings({
        "window_minutes": minutes,
        **thresholds,
        "future_tolerance_minutes": future_tolerance_minutes,
        "max_evidence": max_evidence,
    })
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
        source = item["source_group"]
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

    candidates: list[tuple[Alert, list[Event]]] = []

    def emit(alert: Alert, items: list[Event]) -> None:
        candidates.append((alert, items))

    for (_, account, _), group in by_principal.items():
        login_failures = [item for item in group if item["event"] == "login_failed"]
        for episode in threshold_windows(login_failures, minutes, failure_limit):
            emit(_alert(
                "AUTH-001", "medium", "Muitas falhas de autenticação",
                episode["events"],
                f"{episode['observed_count']} falhas para a conta {account} "
                f"em uma janela de até {minutes} minutos.",
                username=account,
                peak_window=episode["peak_window"],
                observed_count=episode["observed_count"],
            ), episode["events"])

    for group in failed_by_source.values():
        for episode in threshold_windows(
            group, minutes, spray_limit, _account_key,
        ):
            account_count = episode["observed_count"]
            emit(_alert(
                "AUTH-002", "high", "Possível password spraying",
                episode["events"],
                f"Tentativas contra {account_count} contas diferentes em até "
                f"{minutes} minutos.",
                username=None,
                accounts=sorted(set(map(_account_key, episode["peak_window"]))),
                peak_window=episode["peak_window"],
                observed_count=account_count,
            ), episode["events"])

    for (_, account, _), group in by_principal.items():
        failures = [item for item in group if item["event"] == "login_failed"]
        failure_times = [item["_time"] for item in failures]
        for success in group:
            if success["event"] != "login_success":
                continue
            recent = _events_before(failures, failure_times, success, minutes)
            if len(recent) >= success_after_failures_threshold:
                items = [*recent, success]
                emit(_alert(
                    "AUTH-003", "high", "Login após várias falhas", items,
                    f"Login bem-sucedido após {len(recent)} falhas "
                    f"recentes em até {minutes} minutos.",
                    username=account,
                ), items)

    for item in disabled_attempts:
        is_success = item["event"] == "login_success"
        emit(_alert(
            "AUTH-004",
            "high" if is_success else "medium",
            "Autenticação em conta desativada",
            [item],
            "Foi observado um login bem-sucedido em conta marcada como "
            "desativada." if is_success else
            "Foi observada uma tentativa de login em conta marcada como "
            "desativada.",
            username=item["username_normalized"],
        ), [item])

    for (_, account, _), group in mfa_failed_by_principal.items():
        for episode in threshold_windows(group, minutes, mfa_failure_threshold):
            emit(_alert(
                "AUTH-005", "medium", "Várias falhas de MFA",
                episode["events"],
                f"{episode['observed_count']} falhas de MFA para a conta "
                f"{account} em uma janela de até {minutes} minutos.",
                username=account,
                peak_window=episode["peak_window"],
                observed_count=episode["observed_count"],
            ), episode["events"])

    for item in events:
        if (
            item["event"] == "login_success"
            and item["privileged"] is True
            and item["mfa"] is False
        ):
            emit(_alert(
                "AUTH-006", "high", "Conta privilegiada autenticada sem MFA",
                [item],
                "Login bem-sucedido de conta privilegiada sem segundo fator.",
                username=item["username_normalized"],
            ), [item])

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
                items = [*recent, success]
                emit(_alert(
                    "AUTH-007", "high", "Possível fadiga de MFA", items,
                    f"MFA aprovado após {len(recent)} recusas em até "
                    f"{minutes} minutos.",
                    username=account,
                    source_ips=sorted(set(map(_source_key, items))),
                ), items)

    for group in logins_by_source.values():
        failures = [item for item in group if item["event"] == "login_failed"]
        failure_times = [item["_time"] for item in failures]
        for success in group:
            if success["event"] != "login_success":
                continue
            recent = _events_before(failures, failure_times, success, minutes)
            sprayed = sorted(set(map(_account_key, recent)))
            if len(sprayed) >= spray_limit:
                items = [*recent, success]
                emit(_alert(
                    "AUTH-008", "high", "Login após password spraying", items,
                    f"Login bem-sucedido na conta "
                    f"{success['username_normalized']} logo após tentativas "
                    f"contra {len(sprayed)} contas em até {minutes} minutos.",
                    username=success["username_normalized"],
                    accounts=sprayed,
                ), items)

    for (account, _), group in failed_by_account.items():
        for episode in threshold_windows(
            group, minutes, distributed_threshold, _source_key,
        ):
            source_count = episode["observed_count"]
            emit(_alert(
                "AUTH-009", "high", "Possível força bruta distribuída",
                episode["events"],
                f"Falhas contra a conta {account} vindas de {source_count} "
                f"origens diferentes em até {minutes} minutos.",
                username=account,
                source_ip="",
                source_ips=sorted(set(map(_source_key, episode["peak_window"]))),
                peak_window=episode["peak_window"],
                observed_count=source_count,
            ), episode["events"])

    future_limit = now + timedelta(minutes=future_tolerance_minutes)
    future_events = [item for item in events if item["_time"] > future_limit]
    future_by_source: dict[tuple[str, str | None], list[Event]] = {}
    for item in future_events:
        future_by_source.setdefault(
            (item["source_group"], item["system"]), [],
        ).append(item)
    for group in future_by_source.values():
        emit(_alert(
            "AUTH-010", "medium", "Eventos com horário no futuro",
            group,
            f"{len(group)} evento(s) com horário posterior ao momento da "
            f"análise ({_utc_iso(now)}) mais {future_tolerance_minutes} "
            "minutos de tolerância.",
            username=None,
            accounts=sorted(set(map(_account_key, group))),
        ), group)

    unsafe_text_events = [item for item in events if _unsafe_text_fields(item)]
    for item in unsafe_text_events:
        emit(_alert(
            "AUTH-011", "medium", "Caracteres suspeitos em campos do log",
            [item],
            "Caracteres de controle ou invisíveis nos campos: "
            f"{', '.join(_unsafe_text_fields(item))}.",
            username=item["username_normalized"],
        ), [item])

    active = [item for item in suppressions if not item.is_expired(now)]
    matched_counts = {item.id: 0 for item in suppressions}
    alerts: list[Alert] = []
    suppressed: list[SuppressedAlert] = []
    for alert, items in candidates:
        match = next(
            (item for item in active if item.matches(alert["rule"], items)),
            None,
        )
        _limit_evidence(alert, max_evidence)
        if match is None:
            alerts.append(alert)
        else:
            matched_counts[match.id] += 1
            suppressed.append(SuppressedAlert(
                **alert,
                suppression_id=match.id,
                suppression_reason=match.reason,
            ))
    alerts.sort(key=_sort_key)
    suppressed.sort(key=_sort_key)

    suppression_info: list[SuppressionInfo] = [
        {
            "id": item.id,
            "reason": item.reason,
            "rules": sorted(item.rules),
            "expires": item.expires.isoformat() if item.expires else None,
            "expired": item.is_expired(now),
            "matched_alerts": matched_counts[item.id],
        }
        for item in suppressions
    ]
    limitations = [
        "Alertas são heurísticas e não confirmam comprometimento.",
        "Não há baseline para inferir atividade incomum de contas ou "
        "dispositivos.",
        "A precisão depende da qualidade e completude dos eventos fornecidos.",
        "O hash SHA-256 detecta alterações, mas não prova a origem nem a "
        "autenticidade do arquivo.",
    ]
    if any(item["expired"] for item in suppression_info):
        limitations.append(
            "Há exceções vencidas na configuração; elas foram ignoradas."
        )
    return {
        "metadata": {
            "schema_version": SCHEMA_VERSION,
            "tool_version": TOOL_VERSION,
            "ruleset_version": RULESET_VERSION,
            "source_file_name": "",
            "input_sha256": "",
            "input_size_bytes": 0,
            "input": None,
            "config": None,
            "analysis_time_utc": _utc_iso(now),
            "pseudonymized": False,
            "thresholds": {
                "window_minutes": minutes,
                **thresholds,
                "future_tolerance_minutes": future_tolerance_minutes,
                "max_evidence": max_evidence,
            },
            "suppressions": suppression_info,
            "rules": copy.deepcopy(RULES),
            "limitations": limitations,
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
            "suppressed_alerts": len(suppressed),
        },
        "alerts": alerts,
        "suppressed_alerts": suppressed,
    }
