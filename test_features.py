"""Testes das funcionalidades da versão 0.5: origens, evidências, configuração,
--fail-on e conversores de logs reais."""
from collections.abc import Mapping, Sequence
import contextlib
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import random
import tempfile
import unittest

import sentinela
from sentinela import Alert, analyze, main, parse_config, parse_events, parse_input

ROOT = Path(__file__).parent
SAMPLE_EVENTS = ROOT / "sample_auth_events.jsonl"
NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)


def _event(**fields: object) -> dict[str, object]:
    event: dict[str, object] = {
        "timestamp": "2026-10-27T09:00:00Z",
        "source_ip": "203.0.113.50",
        "username": "ana",
        "event": "login_failed",
    }
    event.update(fields)
    return event


def _minute(minute: int, second: int = 0) -> str:
    return f"2026-10-27T09:{minute:02d}:{second:02d}Z"


def _jsonl(events: Sequence[Mapping[str, object]]) -> bytes:
    return "\n".join(json.dumps(dict(event)) for event in events).encode()


def _rules(alerts: Sequence[Alert]) -> list[str]:
    return [alert["rule"] for alert in alerts]


def _run_cli(*args: str) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        try:
            code = main(list(args))
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 2
    return code, stdout.getvalue(), stderr.getvalue()


class SourceAddressTests(unittest.TestCase):
    def test_ipv4_mapped_ipv6_is_the_same_source(self) -> None:
        ips = ["203.0.113.1", "::ffff:203.0.113.1"] * 3
        events = parse_events(_jsonl([
            _event(timestamp=_minute(minute), source_ip=ip)
            for minute, ip in enumerate(ips)
        ]))
        self.assertEqual({item["source_ip_normalized"] for item in events},
                         {"203.0.113.1"})
        self.assertEqual(events[1]["source_ip"], "::ffff:203.0.113.1")
        alerts = analyze(events, now=NOW)["alerts"]
        self.assertEqual(_rules(alerts), ["AUTH-001"])
        self.assertEqual(alerts[0]["source_ip"], "203.0.113.1")

    def test_ipv6_rotation_inside_a_64_is_one_source(self) -> None:
        content = _jsonl([
            _event(timestamp=_minute(minute), source_ip=f"2001:db8:1:1::{minute + 1}")
            for minute in range(5)
        ])
        alerts = analyze(parse_events(content), now=NOW)["alerts"]
        self.assertEqual(_rules(alerts), ["AUTH-001"])
        self.assertEqual(alerts[0]["source_ip"], "2001:db8:1:1::/64")

        exact = analyze(parse_events(content, ipv6_prefix=128), now=NOW)["alerts"]
        self.assertEqual(_rules(exact), ["AUTH-009"])

    def test_ipv6_rotation_cannot_hide_password_spraying(self) -> None:
        alerts = analyze(parse_events(_jsonl([
            _event(
                timestamp=_minute(minute), username=f"user-{minute}",
                source_ip=f"2001:db8:aa:bb:{minute:x}::1",
            )
            for minute in range(5)
        ])), now=NOW)["alerts"]
        self.assertEqual(_rules(alerts), ["AUTH-002"])

    def test_different_64_networks_stay_separate(self) -> None:
        alerts = analyze(parse_events(_jsonl([
            _event(timestamp=_minute(minute), source_ip=f"2001:db8:{minute}::1")
            for minute in range(5)
        ])), now=NOW)["alerts"]
        self.assertEqual(_rules(alerts), ["AUTH-009"])

    def test_pseudonymized_ipv6_network_keeps_grouping(self) -> None:
        events = parse_events(_jsonl([
            _event(timestamp=_minute(minute), source_ip=f"2001:db8:1:1::{minute + 1}")
            for minute in range(5)
        ]))
        hidden = sentinela.pseudonymize_events(events, b"k" * 32)
        alerts = analyze(hidden, now=NOW)["alerts"]
        self.assertEqual(_rules(alerts), ["AUTH-001"])
        self.assertTrue(alerts[0]["source_ip"].startswith("net-"))
        self.assertNotIn("2001", json.dumps(alerts))


class EvidenceLimitTests(unittest.TestCase):
    def _flood(self) -> list[sentinela.Event]:
        return parse_events(_jsonl([
            _event(timestamp=_minute(0, second % 60), event_id=f"e{second}")
            for second in range(1000)
        ]))

    def test_large_alert_keeps_head_tail_and_full_hash(self) -> None:
        events = self._flood()
        full = analyze(events, max_evidence=0, now=NOW)["alerts"][0]
        limited = analyze(events, max_evidence=10, now=NOW)["alerts"][0]

        self.assertEqual(len(full["evidence"]), 1000)
        self.assertFalse(full["evidence_truncated"])
        self.assertEqual(len(limited["evidence"]), 10)
        self.assertTrue(limited["evidence_truncated"])
        self.assertEqual(limited["evidence_total"], 1000)
        self.assertEqual(limited["evidence"][:5], full["evidence"][:5])
        self.assertEqual(limited["evidence"][-5:], full["evidence"][-5:])
        self.assertEqual(limited["evidence_sha256"], full["evidence_sha256"])
        expected = hashlib.sha256(json.dumps(
            full["evidence"], ensure_ascii=False, sort_keys=True,
            separators=(",", ":"),
        ).encode()).hexdigest()
        self.assertEqual(full["evidence_sha256"], expected)

    def test_default_limit_keeps_report_small(self) -> None:
        report = analyze(self._flood(), now=NOW)
        self.assertEqual(len(report["alerts"][0]["evidence"]), 200)
        self.assertLess(len(sentinela.render_json(report)), 400_000)

    def test_odd_limit(self) -> None:
        alert = analyze(self._flood(), max_evidence=3, now=NOW)["alerts"][0]
        self.assertEqual(len(alert["evidence"]), 3)


SCANNER_CONFIG = {
    "settings": {"spray_threshold": 3},
    "suppressions": [{
        "id": "scanner-vuln",
        "reason": "Scanner de vulnerabilidades autorizado (chamado 1234).",
        "rules": ["AUTH-001", "AUTH-002"],
        "source_networks": ["198.51.100.0/24"],
        "expires": "2099-12-31",
    }],
}


def _spray(source_ip: str, count: int = 3) -> list[dict[str, object]]:
    return [
        _event(timestamp=_minute(minute), username=f"user-{minute}",
               source_ip=source_ip)
        for minute in range(count)
    ]


class ConfigTests(unittest.TestCase):
    def _config(self, data: object) -> sentinela.Config:
        return parse_config(json.dumps(data).encode(), "config.json")

    def test_suppression_moves_alert_to_suppressed_list(self) -> None:
        config = self._config(SCANNER_CONFIG)
        report = analyze(
            parse_events(_jsonl(_spray("198.51.100.7"))), spray_limit=3,
            suppressions=config.suppressions, now=NOW,
        )
        self.assertEqual(report["alerts"], [])
        self.assertEqual(len(report["suppressed_alerts"]), 1)
        suppressed = report["suppressed_alerts"][0]
        self.assertEqual(suppressed["rule"], "AUTH-002")
        self.assertEqual(suppressed["suppression_id"], "scanner-vuln")
        self.assertEqual(report["summary"]["suppressed_alerts"], 1)
        self.assertEqual(report["metadata"]["suppressions"][0]["matched_alerts"], 1)

    def test_suppression_requires_every_event_to_match(self) -> None:
        config = self._config({"suppressions": [{
            "id": "conta-teste", "reason": "Conta de teste do QA.",
            "usernames": ["user-0"],
        }]})
        report = analyze(
            parse_events(_jsonl(_spray("203.0.113.9"))), spray_limit=3,
            suppressions=config.suppressions, now=NOW,
        )
        self.assertEqual(_rules(report["alerts"]), ["AUTH-002"])

    def test_other_sources_are_not_suppressed(self) -> None:
        config = self._config(SCANNER_CONFIG)
        report = analyze(
            parse_events(_jsonl(_spray("203.0.113.9"))), spray_limit=3,
            suppressions=config.suppressions, now=NOW,
        )
        self.assertEqual(_rules(report["alerts"]), ["AUTH-002"])

    def test_expired_suppression_is_ignored(self) -> None:
        data = json.loads(json.dumps(SCANNER_CONFIG))
        data["suppressions"][0]["expires"] = "2026-01-01"
        report = analyze(
            parse_events(_jsonl(_spray("198.51.100.7"))), spray_limit=3,
            suppressions=self._config(data).suppressions, now=NOW,
        )
        self.assertEqual(_rules(report["alerts"]), ["AUTH-002"])
        self.assertTrue(report["metadata"]["suppressions"][0]["expired"])
        self.assertTrue(any(
            "vencidas" in note for note in report["metadata"]["limitations"]
        ))

    def test_integrity_rules_cannot_be_suppressed(self) -> None:
        with self.assertRaisesRegex(ValueError, "não pode ser suprimida"):
            self._config({"suppressions": [{
                "id": "x", "reason": "y", "rules": ["AUTH-011"],
                "usernames": ["ana"],
            }]})
        config = self._config({"suppressions": [{
            "id": "x", "reason": "y", "usernames": ["ana"],
        }]})
        report = analyze(
            parse_events(_jsonl([_event(device="pc" + chr(0x202E))])),
            suppressions=config.suppressions, now=NOW,
        )
        self.assertEqual(_rules(report["alerts"]), ["AUTH-011"])

    def test_invalid_configurations(self) -> None:
        cases: dict[str, object] = {
            "campos desconhecidos": {"settngs": {}},
            "parâmetro desconhecido": {"settings": {"limite": 3}},
            "inteiro entre": {"settings": {"failure_threshold": 0}},
            "inteiro entre 32": {"settings": {"ipv6_prefix": 8}},
            "reason é obrigatório": {"suppressions": [
                {"id": "a", "source_networks": ["10.0.0.0/8"]},
            ]},
            "ao menos um critério": {"suppressions": [{"id": "a", "reason": "b"}]},
            "rede inválida": {"suppressions": [
                {"id": "a", "reason": "b", "source_networks": ["10.0.0.300/8"]},
            ]},
            "regra desconhecida": {"suppressions": [
                {"id": "a", "reason": "b", "rules": ["AUTH-999"],
                 "usernames": ["x"]},
            ]},
            "AAAA-MM-DD": {"suppressions": [
                {"id": "a", "reason": "b", "usernames": ["x"],
                 "expires": "31/12/2099"},
            ]},
            "repetidos": {"suppressions": [
                {"id": "a", "reason": "b", "usernames": ["x"]},
                {"id": "a", "reason": "c", "usernames": ["y"]},
            ]},
        }
        for message, data in cases.items():
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValueError, message):
                    self._config(data)
        with self.assertRaisesRegex(ValueError, "inteiro entre"):
            self._config({"settings": {"failure_threshold": True}})

    def test_cli_precedence_and_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps({
                "settings": {"failure_threshold": 99},
            }), encoding="utf-8")
            code, stdout, _ = _run_cli(
                "--input", str(SAMPLE_EVENTS), "--config", str(config_path),
            )
            report = json.loads(stdout)
            self.assertEqual(code, 0)
            self.assertEqual(report["metadata"]["thresholds"]["failure_threshold"], 99)
            self.assertNotIn("AUTH-001", _rules(report["alerts"]))
            self.assertEqual(
                report["metadata"]["config"]["sha256"],
                hashlib.sha256(config_path.read_bytes()).hexdigest(),
            )

            code, stdout, _ = _run_cli(
                "--input", str(SAMPLE_EVENTS), "--config", str(config_path),
                "--failure-threshold", "5",
            )
            self.assertIn("AUTH-001", _rules(json.loads(stdout)["alerts"]))

    def test_example_config_is_valid(self) -> None:
        config = sentinela.load_config(ROOT / "config.example.json")
        self.assertEqual(len(config.suppressions), 2)
        self.assertEqual(config.settings["ipv6_prefix"], 64)

    def test_output_cannot_overwrite_config(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text("{}", encoding="utf-8")
            code, _, stderr = _run_cli(
                "--input", str(SAMPLE_EVENTS), "--config", str(config_path),
                "--output", str(config_path), "--force",
            )
            self.assertEqual(code, 2)
            self.assertIn("configuração", stderr)
            self.assertEqual(config_path.read_text(encoding="utf-8"), "{}")

    def test_suppressed_alerts_in_csv(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps(SCANNER_CONFIG), encoding="utf-8")
            input_path = Path(directory) / "events.jsonl"
            input_path.write_bytes(_jsonl(_spray("198.51.100.7")))
            code, stdout, _ = _run_cli(
                "--input", str(input_path), "--config", str(config_path),
                "--format", "csv",
            )
        self.assertEqual(code, 0)
        self.assertIn("suppressed_alert,AUTH-002", stdout)
        self.assertIn("scanner-vuln", stdout)


class FailOnTests(unittest.TestCase):
    def test_exit_code_reflects_alert_severity(self) -> None:
        cases = {"medium": 1, "high": 1, "critical": 0}
        for level, expected in cases.items():
            with self.subTest(level=level):
                code, stdout, _ = _run_cli(
                    "--input", str(SAMPLE_EVENTS), "--fail-on", level,
                )
                self.assertEqual(code, expected)
                self.assertTrue(json.loads(stdout)["alerts"])

    def test_report_is_written_before_failing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "rel.json"
            code, _, _ = _run_cli(
                "--input", str(SAMPLE_EVENTS), "--output", str(output),
                "--fail-on", "high",
            )
            self.assertEqual(code, 1)
            self.assertTrue(output.exists())


LINUX_ISO_LOG = "\n".join([
    "2026-10-27T09:00:00-03:00 srv1 sshd[100]: Connection from 203.0.113.7 port 1",
    "2026-10-27T09:00:01-03:00 srv1 sshd[100]: Invalid user admin from 203.0.113.7 port 1",
    "2026-10-27T09:00:02-03:00 srv1 sshd[100]: Failed password for invalid user "
    "admin from 203.0.113.7 port 51000 ssh2",
    "2026-10-27T09:00:03-03:00 srv1 sshd[100]: message repeated 3 times: "
    "[ Failed password for invalid user admin from 203.0.113.7 port 51000 ssh2]",
    "2026-10-27T09:00:04-03:00 srv1 sshd-session[101]: Failed password for admin "
    "from ::ffff:203.0.113.7 port 51001 ssh2",
    "2026-10-27T09:00:05-03:00 srv1 sshd[102]: Accepted password for admin from "
    "203.0.113.7 port 51002 ssh2",
    "2026-10-27T09:00:06-03:00 srv1 CRON[5]: pam_unix(cron:session): session opened",
])


class LinuxAuthTests(unittest.TestCase):
    def test_iso_syslog(self) -> None:
        result = parse_input(LINUX_ISO_LOG.encode(), "linux-auth")
        events = result["events"]
        self.assertEqual(len(events), 6)
        self.assertEqual(result["info"]["skipped_irrelevant"], 3)
        self.assertEqual({item["system"] for item in events}, {"ssh:srv1"})
        self.assertEqual({item["source_group"] for item in events}, {"203.0.113.7"})
        self.assertEqual(
            [item["event_id"] for item in events[1:4]],
            ["line:4:1", "line:4:2", "line:4:3"],
        )
        alerts = analyze(events, now=NOW)["alerts"]
        self.assertEqual(_rules(alerts), ["AUTH-001", "AUTH-003"])

    def test_classic_syslog_requires_year_and_offset(self) -> None:
        log = (
            b"Oct 27 09:00:02 srv1 sshd[100]: Failed password for root from "
            b"203.0.113.7 port 51000 ssh2"
        )
        with self.assertRaisesRegex(ValueError, "--syslog-year"):
            parse_input(log, "linux-auth")
        events = parse_input(
            log, "linux-auth", syslog_year=2026, syslog_utc_offset="-03:00",
        )["events"]
        self.assertEqual(events[0]["_time"].isoformat(), "2026-10-27T12:00:02+00:00")
        with self.assertRaisesRegex(ValueError, "syslog-utc-offset"):
            parse_input(log, "linux-auth", syslog_year=2026, syslog_utc_offset="BRT")

    def test_cli_with_linux_log(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "auth.log"
            path.write_text(LINUX_ISO_LOG, encoding="utf-8")
            code, stdout, _ = _run_cli(
                "--input", str(path), "--input-format", "linux-auth",
            )
        self.assertEqual(code, 0)
        report = json.loads(stdout)
        self.assertEqual(report["metadata"]["input"]["format"], "linux-auth")
        self.assertEqual(report["metadata"]["input"]["events"], 6)

    def test_repeat_count_is_capped(self) -> None:
        log = (
            b"2026-10-27T09:00:03Z srv1 sshd[1]: message repeated 999999999 times:"
            b" [ Failed password for root from 203.0.113.7 port 1 ssh2]"
        )
        events = parse_input(log, "linux-auth")["events"]
        self.assertEqual(len(events), sentinela.models.MAX_REPEAT)


def _windows_event(
    event_id: int,
    record: int,
    *,
    user: str = "ana",
    ip: str = "203.0.113.20",
    second: int = 0,
    sub_status: str = "0xc000006a",
    elevated: str = "%%1843",
    logon_type: str = "3",
) -> str:
    data = {
        "TargetUserName": user,
        "TargetDomainName": "CORP",
        "IpAddress": ip,
        "LogonType": logon_type,
        "WorkstationName": "ATACANTE-PC",
        "AuthenticationPackageName": "NTLM",
    }
    if event_id == 4625:
        data.update({"Status": "0xc000006d", "SubStatus": sub_status})
    else:
        data["ElevatedToken"] = elevated
    fields = "".join(
        f"<Data Name='{name}'>{value}</Data>" for name, value in data.items()
    )
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        f"<System><EventID>{event_id}</EventID>"
        f"<TimeCreated SystemTime='2026-10-27T12:00:{second:02d}.1234567Z'/>"
        f"<EventRecordID>{record}</EventRecordID><Computer>DC01.corp.local"
        f"</Computer></System><EventData>{fields}</EventData></Event>"
    )


class WindowsXmlTests(unittest.TestCase):
    def _xml(self) -> str:
        events = [_windows_event(4625, 100 + second, second=second) for second in range(5)]
        events.append(_windows_event(4624, 200, second=10, elevated="%%1842"))
        events.append(_windows_event(4624, 201, user="DC01$", second=11))
        events.append(_windows_event(4624, 202, ip="-", second=12))
        events.append(_windows_event(4625, 203, user="velho", second=13,
                                     sub_status="0xC0000072"))
        return "<?xml version='1.0'?>" + "\n".join(events)

    def test_security_events(self) -> None:
        result = parse_input(self._xml().encode(), "windows-xml")
        events = result["events"]
        self.assertEqual(len(events), 7)
        self.assertEqual(result["info"]["skipped_irrelevant"], 2)
        self.assertEqual(events[0]["username"], "CORP\\ana")
        self.assertEqual(events[0]["event_id"], "DC01.corp.local:100")
        self.assertEqual(events[0]["system"], "windows:DC01.corp.local")
        alerts = analyze(events, now=NOW)["alerts"]
        by_rule = {alert["rule"]: alert for alert in alerts}
        self.assertEqual(sorted(by_rule), ["AUTH-001", "AUTH-003", "AUTH-004"])
        self.assertEqual(by_rule["AUTH-003"]["severity"], "critical")
        self.assertTrue(by_rule["AUTH-003"]["privileged_involved"])
        self.assertEqual(by_rule["AUTH-004"]["username"], "corp\\velho")

    def test_utf16_file_from_powershell_redirect(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "security.xml"
            path.write_bytes(self._xml().encode("utf-16"))
            code, stdout, stderr = _run_cli(
                "--input", str(path), "--input-format", "windows-xml",
            )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout)["metadata"]["input"]["events"], 7)

    def test_rejects_entity_expansion_and_bad_xml(self) -> None:
        bomb = (
            '<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]>'
            "<Event>&lol2;</Event>"
        )
        with self.assertRaisesRegex(ValueError, "DOCTYPE"):
            parse_input(bomb.encode(), "windows-xml")
        with self.assertRaisesRegex(ValueError, "XML inválido"):
            parse_input(b"<Event><System>", "windows-xml")


def _entra(code: int, minute: int, **extra: object) -> dict[str, object]:
    record: dict[str, object] = {
        "id": f"id-{code}-{minute}",
        "createdDateTime": _minute(minute),
        "userPrincipalName": "ana@contoso.com",
        "ipAddress": "203.0.113.30",
        "appDisplayName": "Office 365",
        "clientAppUsed": "Browser",
        "authenticationRequirement": "singleFactorAuthentication",
        "status": {"errorCode": code},
        "deviceDetail": {"displayName": ""},
    }
    record.update(extra)
    return record


class EntraTests(unittest.TestCase):
    def test_sign_in_logs(self) -> None:
        records = [_entra(50126, minute) for minute in range(5)]
        records += [_entra(500121, 5 + minute) for minute in range(3)]
        records.append(_entra(
            0, 8, authenticationRequirement="multiFactorAuthentication",
        ))
        records.append(_entra(50057, 20, userPrincipalName="ex@contoso.com"))
        records.append(_entra(50074, 21))
        records.append({"id": "sem-status"})
        result = parse_input(json.dumps({"value": records}).encode(), "entra-json")
        info = result["info"]
        self.assertEqual(info["skipped_irrelevant"], 1)
        self.assertEqual(info["skipped_invalid"], 1)
        self.assertEqual(info["events"], 11)
        alerts = analyze(result["events"], now=NOW)["alerts"]
        self.assertEqual(
            sorted(_rules(alerts)), ["AUTH-001", "AUTH-003", "AUTH-004", "AUTH-007"],
        )

    def test_plain_list_and_wrong_shape(self) -> None:
        result = parse_input(json.dumps([_entra(0, 1)]).encode(), "entra-json")
        self.assertEqual(result["events"][0]["mfa"], False)
        with self.assertRaisesRegex(ValueError, "lista de registros"):
            parse_input(b'{"registros": []}', "entra-json")


class ConverterFuzzTests(unittest.TestCase):
    def test_converters_never_crash(self) -> None:
        rng = random.Random(42)
        seeds: dict[sentinela.models.InputFormat, str] = {
            "linux-auth": LINUX_ISO_LOG,
            "windows-xml": "".join(
                _windows_event(4625, record, second=record) for record in range(3)
            ),
            "entra-json": json.dumps([_entra(50126, 1), _entra(0, 2)]),
        }
        alphabet = "<>/='\"{}[]:,0123456789xX- \n\t&;!#"
        for input_format, seed in seeds.items():
            for iteration in range(300):
                chars = list(seed)
                for _ in range(rng.randint(1, 8)):
                    position = rng.randrange(len(chars) + 1)
                    if rng.random() < 0.5 and chars:
                        del chars[min(position, len(chars) - 1)]
                    else:
                        chars.insert(position, rng.choice(alphabet))
                content = "".join(chars).encode("utf-8", "surrogatepass")
                with self.subTest(format=input_format, iteration=iteration):
                    try:
                        result = parse_input(content, input_format)
                    except ValueError:
                        continue
                    sentinela.render_json(analyze(result["events"], now=NOW))


if __name__ == "__main__":
    unittest.main()
