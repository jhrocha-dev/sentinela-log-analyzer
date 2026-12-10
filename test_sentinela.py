from collections.abc import Mapping, Sequence
import contextlib
import csv
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import random
import tempfile
import unittest
from unittest.mock import patch

import sentinela
from sentinela import (
    RULESET_VERSION, SCHEMA_VERSION, Alert, Event, analyze, main, read_events,
)


ROOT = Path(__file__).parent
SAMPLE_EVENTS = ROOT / "sample_auth_events.jsonl"


class ReadEventsTests(unittest.TestCase):
    def test_rejects_non_string_event_values(self) -> None:
        invalid_events: tuple[list[object] | dict[str, object], ...] = ([], {})
        for event in invalid_events:
            with self.subTest(event=event), tempfile.TemporaryDirectory() as directory:
                input_path = Path(directory) / "events.jsonl"
                input_path.write_text(json.dumps({
                    "timestamp": "2026-10-27T09:00:00-03:00",
                    "source_ip": "203.0.113.1",
                    "username": "ana",
                    "event": event,
                }), encoding="utf-8")

                with self.assertRaisesRegex(ValueError, "event deve ser"):
                    read_events(input_path)

    def test_unicode_line_separator_inside_json_string_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / "events.jsonl"
            input_path.write_text(
                '{"timestamp":"2026-10-27T09:00:00Z","source_ip":"203.0.113.1",'
                '"username":"anax","event":"login_failed"}\n'
                '{"timestamp":"2026-10-27T09:01:00Z","source_ip":"203.0.113.1",'
                '"username":"bia","event":"login_failed"}',
                encoding="utf-8",
            )

            events = read_events(input_path)

        self.assertEqual([event["username"] for event in events], ["anax", "bia"])
        self.assertEqual([event["source_line"] for event in events], [1, 2])

    def test_rejects_duplicate_json_keys(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / "events.jsonl"
            input_path.write_text(
                '{"timestamp":"2026-10-27T09:00:00Z",'
                '"source_ip":"203.0.113.1","username":"ana",'
                '"event":"login_failed","event":"login_success"}',
                encoding="utf-8",
            )

            with self.assertRaisesRegex(ValueError, "chave JSON duplicada"):
                read_events(input_path)

    def test_normalizes_source_ip_and_timestamp_while_preserving_originals(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / "events.jsonl"
            input_path.write_text(json.dumps({
                "timestamp": "2026-10-27T12:00:00+03:00",
                "source_ip": "2001:0db8::1",
                "username": "ana",
                "event": "login_failed",
                "event_id": "auth-123",
                "system": "vpn",
                "auth_method": "password",
                "mfa": True,
                "device": "laptop-01",
                "account_status": "active",
                "privileged": False,
            }), encoding="utf-8")

            event = read_events(input_path)[0]

        self.assertEqual(event["timestamp"], "2026-10-27T12:00:00+03:00")
        self.assertEqual(event["source_ip_normalized"], "2001:db8::1")
        self.assertEqual(event["_time"].isoformat(), "2026-10-27T09:00:00+00:00")
        self.assertEqual(event["event_id"], "auth-123")
        self.assertEqual(event["system"], "vpn")

    def test_rejects_invalid_ip_and_sensitive_fields(self) -> None:
        base_event = {
            "timestamp": "2026-10-27T09:00:00-03:00",
            "source_ip": "not-an-ip",
            "username": "ana",
            "event": "login_failed",
        }
        cases = (
            (base_event, "source_ip não é"),
            ({**base_event, "source_ip": "203.0.113.1", "accessToken": "do-not-log"},
             "campo sensível"),
        )
        for event, message in cases:
            with self.subTest(event=event), tempfile.TemporaryDirectory() as directory:
                input_path = Path(directory) / "events.jsonl"
                input_path.write_text(json.dumps(event), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, message):
                    read_events(input_path)

    def test_sorts_out_of_order_events_by_utc_and_keeps_source_lines(self) -> None:
        source_events = [
            {
                "timestamp": "2026-10-27T10:00:00+03:00",
                "source_ip": "203.0.113.1",
                "username": "later",
                "event": "login_failed",
            },
            {
                "timestamp": "2026-10-27T05:00:00Z",
                "source_ip": "203.0.113.2",
                "username": "earlier",
                "event": "login_failed",
            },
        ]
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / "events.jsonl"
            input_path.write_text(
                "\n".join(json.dumps(event) for event in source_events),
                encoding="utf-8",
            )

            events = read_events(input_path)

        self.assertEqual([event["username"] for event in events], ["earlier", "later"])
        self.assertEqual([event["source_line"] for event in events], [2, 1])

    def test_rejects_non_boolean_context_fields(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / "events.jsonl"
            input_path.write_text(json.dumps({
                "timestamp": "2026-10-27T09:00:00-03:00",
                "source_ip": "203.0.113.1",
                "username": "ana",
                "event": "login_failed",
                "privileged": "false",
            }), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "privileged deve ser booleano"):
                read_events(input_path)


class CliTests(unittest.TestCase):
    def test_csv_includes_password_spray_accounts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "alerts.csv"
            with patch("sys.argv", [
                "sentinela", "--input", str(SAMPLE_EVENTS),
                "--format", "csv", "--output", str(output_path),
            ]):
                self.assertEqual(main(), 0)

            with output_path.open(encoding="utf-8", newline="") as output_file:
                rows = list(csv.DictReader(output_file))

            spray_alert = next(row for row in rows if row["rule"] == "AUTH-002")
            self.assertEqual(
                json.loads(spray_alert["accounts"]),
                ["bruno", "carla", "diego", "eva", "felipe"],
            )

    def test_csv_neutralizes_formula_like_log_values(self) -> None:
        malicious_values = (
            "=1+1",
            "+1+1",
            "-1+1",
            "@SUM(A1:A2)",
            " \t=1+1",
            "\t=1+1",
            "\r=1+1",
            "\n=1+1",
        )
        events: list[dict[str, object]] = []
        for index, value in enumerate(malicious_values):
            source_ip = f"198.51.100.{index + 1}"
            for minute in range(5):
                events.append({
                    "timestamp": f"2026-10-27T09:0{minute}:00-03:00",
                    "source_ip": source_ip,
                    "username": value,
                    "event": "login_failed",
                })

        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / "events.jsonl"
            output_path = Path(directory) / "alerts.csv"
            input_path.write_text(
                "\n".join(json.dumps(event) for event in events),
                encoding="utf-8",
            )
            with patch("sys.argv", [
                "sentinela", "--input", str(input_path),
                "--format", "csv", "--output", str(output_path),
            ]):
                self.assertEqual(main(), 0)

            with output_path.open(encoding="utf-8", newline="") as output_file:
                rows = list(csv.DictReader(output_file))

        alert_rows = [row for row in rows if row["record_type"] == "alert"]
        self.assertEqual(
            sum(row["rule"] == "AUTH-001" for row in alert_rows),
            len(malicious_values),
        )
        # As variações com espaço/controle normalizam para a mesma conta
        # "=1+1", atacada a partir de 5 IPs.
        distributed = [row for row in alert_rows if row["rule"] == "AUTH-009"]
        self.assertEqual([row["username"] for row in distributed], ["'=1+1"])
        self.assertEqual(
            sum(row["rule"] == "AUTH-011" for row in alert_rows), 4 * 5,
        )
        for row in rows:
            for column, cell in row.items():
                if column in {"report_metadata_json", "evidence_json"}:
                    continue
                with self.subTest(column=column, cell=cell):
                    self.assertNotIn(cell.lstrip(" ")[:1], {"=", "+", "-", "@"})
                    self.assertTrue(cell.isprintable() or cell == "")
        for row in alert_rows:
            self.assertTrue(row["username"].startswith("'"))
            evidence = json.loads(row["evidence_json"].removeprefix("'"))
            self.assertIn(evidence[0]["username"], malicious_values)

    def test_malformed_event_returns_cli_error_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / "events.jsonl"
            input_path.write_text(json.dumps({
                "timestamp": "2026-10-27T09:00:00-03:00",
                "source_ip": "203.0.113.1",
                "username": "ana",
                "event": [],
            }), encoding="utf-8")

            with patch("sys.argv", ["sentinela", "--input", str(input_path)]):
                with patch("sys.stderr") as stderr:
                    self.assertEqual(main(), 2)

            error_output = "".join(
                call.args[0] for call in stderr.write.call_args_list
            )
            self.assertIn("Erro:", error_output)
            self.assertNotIn("Traceback", error_output)

    def test_cli_prevents_overwriting_the_input_file(self) -> None:
        original_content = SAMPLE_EVENTS.read_text(encoding="utf-8")
        with patch("sys.argv", [
            "sentinela", "--input", str(SAMPLE_EVENTS),
            "--output", str(SAMPLE_EVENTS),
        ]):
            with patch("sys.stderr"):
                with self.assertRaises(SystemExit) as error:
                    main()

        self.assertEqual(error.exception.code, 2)
        self.assertEqual(SAMPLE_EVENTS.read_text(encoding="utf-8"), original_content)

    def test_cli_prevents_overwriting_input_through_hard_link(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / "events.jsonl"
            output_path = Path(directory) / "report.json"
            original_content = (
                '{"timestamp":"2026-10-27T09:00:00Z",'
                '"source_ip":"203.0.113.1","username":"ana",'
                '"event":"login_success"}\n'
            )
            input_path.write_text(original_content, encoding="utf-8")
            try:
                os.link(input_path, output_path)
            except OSError as exc:
                self.skipTest(f"hard links indisponíveis: {exc}")

            with patch("sys.argv", [
                "sentinela", "--input", str(input_path),
                "--output", str(output_path),
            ]):
                with patch("sys.stderr"):
                    with self.assertRaises(SystemExit) as error:
                        main()

            self.assertEqual(error.exception.code, 2)
            self.assertEqual(input_path.read_text(encoding="utf-8"), original_content)

    def test_json_report_contains_hash_and_rule_thresholds(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "report.json"
            with patch("sys.argv", [
                "sentinela", "--input", str(SAMPLE_EVENTS),
                "--output", str(output_path),
            ]):
                self.assertEqual(main(), 0)

            report = json.loads(output_path.read_text(encoding="utf-8"))

        self.assertEqual(
            report["metadata"]["input_sha256"],
            hashlib.sha256(SAMPLE_EVENTS.read_bytes()).hexdigest(),
        )
        self.assertEqual(report["metadata"]["schema_version"], SCHEMA_VERSION)
        self.assertEqual(report["metadata"]["ruleset_version"], RULESET_VERSION)
        self.assertEqual(report["metadata"]["thresholds"]["mfa_failure_threshold"], 5)
        self.assertEqual(
            report["metadata"]["rules"]["AUTH-004"]["severity"], "variable",
        )
        self.assertIn("analysis_time_utc", report["metadata"])
        self.assertTrue(report["alerts"][0]["evidence"])

    def test_csv_contains_audit_metadata_and_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "alerts.csv"
            with patch("sys.argv", [
                "sentinela", "--input", str(SAMPLE_EVENTS),
                "--format", "csv", "--output", str(output_path),
            ]):
                self.assertEqual(main(), 0)

            with output_path.open(encoding="utf-8", newline="") as output_file:
                rows = list(csv.DictReader(output_file))

        spray_alert = next(row for row in rows if row["rule"] == "AUTH-002")
        metadata_row = next(row for row in rows if row["record_type"] == "metadata")
        evidence = json.loads(spray_alert["evidence_json"])
        metadata = json.loads(metadata_row["report_metadata_json"])
        self.assertEqual(len(evidence), int(spray_alert["evidence_count"]))
        self.assertEqual(metadata_row["input_sha256"], metadata["input_sha256"])
        self.assertEqual(metadata["schema_version"], SCHEMA_VERSION)
        self.assertEqual(metadata["ruleset_version"], RULESET_VERSION)

    def test_csv_has_no_blank_lines(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "alerts.csv"
            with patch("sys.argv", [
                "sentinela", "--input", str(SAMPLE_EVENTS),
                "--format", "csv", "--output", str(output_path),
            ]):
                self.assertEqual(main(), 0)

            content = output_path.read_bytes()

        self.assertNotIn(b"\r", content)
        self.assertFalse(content.endswith(b"\n\n"))
        rows = list(csv.reader(content.decode("utf-8").splitlines()))
        self.assertNotIn([], rows)

    def test_csv_keeps_metadata_when_there_are_no_alerts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / "events.jsonl"
            output_path = Path(directory) / "alerts.csv"
            input_path.write_text("", encoding="utf-8")

            with patch("sys.argv", [
                "sentinela", "--input", str(input_path),
                "--format", "csv", "--output", str(output_path),
            ]):
                self.assertEqual(main(), 0)

            with output_path.open(encoding="utf-8", newline="") as output_file:
                rows = list(csv.DictReader(output_file))

        self.assertEqual([row["record_type"] for row in rows], ["metadata"])
        metadata = json.loads(rows[0]["report_metadata_json"])
        self.assertEqual(metadata["input_sha256"], rows[0]["input_sha256"])


class AnalysisTests(unittest.TestCase):
    def _events(
        self, events: Sequence[Mapping[str, object]],
    ) -> list[Event]:
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / "events.jsonl"
            input_path.write_text(
                "\n".join(json.dumps(dict(event)) for event in events),
                encoding="utf-8",
            )
            return read_events(input_path)

    def test_spray_evidence_covers_the_whole_active_episode(self) -> None:
        events = [{
            "timestamp": f"2026-10-27T09:0{minute}:00-03:00",
            "source_ip": "203.0.113.10",
            "username": f"user-{minute}",
            "event": "login_failed",
        } for minute in range(6)]

        report = analyze(self._events(events), 10, 5, 5)
        spray_alert = next(
            item for item in report["alerts"] if item["rule"] == "AUTH-002"
        )

        self.assertEqual(spray_alert["accounts"], [f"user-{i}" for i in range(6)])
        self.assertEqual(spray_alert["observed_count"], 6)
        self.assertEqual(len(spray_alert["evidence"]), 6)
        self.assertEqual(len(spray_alert["accounts"]), spray_alert["observed_count"])

    def test_spray_episode_reports_peak_window_count_and_full_evidence(self) -> None:
        events = [{
            "timestamp": f"2026-10-27T09:0{minute}:00Z",
            "source_ip": "203.0.113.21",
            "username": f"user-{minute}",
            "event": "login_failed",
            "system": "vpn",
        } for minute in range(5)]

        report = analyze(self._events(events), 2, 5, 3)
        spray_alert = next(
            item for item in report["alerts"] if item["rule"] == "AUTH-002"
        )

        self.assertEqual(spray_alert["observed_count"], 3)
        self.assertEqual(spray_alert["accounts"], ["user-0", "user-1", "user-2"])
        self.assertEqual(len(spray_alert["evidence"]), 5)
        self.assertEqual(spray_alert["first_seen_utc"], "2026-10-27T09:00:00Z")
        self.assertEqual(spray_alert["last_seen_utc"], "2026-10-27T09:04:00Z")
        self.assertEqual(
            spray_alert["peak_window_first_seen_utc"], "2026-10-27T09:00:00Z",
        )
        self.assertEqual(
            spray_alert["peak_window_last_seen_utc"], "2026-10-27T09:02:00Z",
        )

    def test_auth001_repeated_failures_include_supporting_events(self) -> None:
        events = [{
            "timestamp": f"2026-10-27T09:0{minute}:00-03:00",
            "source_ip": "203.0.113.14",
            "username": "ana",
            "event": "login_failed",
        } for minute in range(5)]

        report = analyze(self._events(events), 10, 5, 5)
        failure_alert = next(
            item for item in report["alerts"] if item["rule"] == "AUTH-001"
        )

        self.assertEqual(failure_alert["observed_count"], 5)
        self.assertEqual(len(failure_alert["evidence"]), 5)

    def test_failure_episode_reports_peak_window_count_and_full_evidence(self) -> None:
        events = [{
            "timestamp": f"2026-10-27T09:0{minute}:00Z",
            "source_ip": "203.0.113.22",
            "username": "ana",
            "event": "login_failed",
            "system": "vpn",
        } for minute in range(5)]

        report = analyze(self._events(events), 2, 3, 5)
        failure_alert = next(
            item for item in report["alerts"] if item["rule"] == "AUTH-001"
        )

        self.assertEqual(failure_alert["observed_count"], 3)
        self.assertEqual(len(failure_alert["evidence"]), 5)
        self.assertEqual(
            failure_alert["peak_window_first_seen_utc"], "2026-10-27T09:00:00Z",
        )
        self.assertEqual(
            failure_alert["peak_window_last_seen_utc"], "2026-10-27T09:02:00Z",
        )

    def test_mfa_failure_rule_has_all_supporting_events(self) -> None:
        events = [{
            "timestamp": f"2026-10-27T09:0{minute}:00-03:00",
            "source_ip": "203.0.113.11",
            "username": "ana",
            "event": "mfa_failed",
        } for minute in range(5)]

        report = analyze(self._events(events), 10, 5, 5)
        mfa_alert = next(
            item for item in report["alerts"] if item["rule"] == "AUTH-005"
        )

        self.assertEqual(mfa_alert["observed_count"], 5)
        self.assertEqual(len(mfa_alert["evidence"]), 5)
        self.assertEqual(report["summary"]["mfa_failures"], 5)

    def test_successful_login_to_disabled_account_is_high_severity(self) -> None:
        events = [{
            "timestamp": "2026-10-27T09:00:00-03:00",
            "source_ip": "203.0.113.12",
            "username": "former-user",
            "event": "login_success",
            "account_status": "disabled",
        }]

        report = analyze(self._events(events), 10, 5, 5)
        disabled_alert = next(
            item for item in report["alerts"] if item["rule"] == "AUTH-004"
        )

        self.assertEqual(disabled_alert["severity"], "high")
        self.assertEqual(disabled_alert["evidence"][0]["account_status"], "disabled")

    def test_authentication_alerts_are_isolated_by_system(self) -> None:
        events: list[dict[str, object]] = []
        for minute, system in enumerate(("idp-a", "idp-a", "idp-a", "idp-b", "idp-b")):
            events.append({
                "timestamp": f"2026-10-27T09:0{minute}:00Z",
                "source_ip": "203.0.113.16",
                "username": "ana",
                "event": "login_failed",
                "system": system,
            })
        for minute, system in enumerate(("vpn-a", "vpn-b", "vpn-c", "vpn-d", "vpn-e")):
            events.append({
                "timestamp": f"2026-10-27T09:0{minute}:00Z",
                "source_ip": "203.0.113.17",
                "username": f"user-{minute}",
                "event": "login_failed",
                "system": system,
            })
        for minute, system in enumerate(("mfa-a", "mfa-a", "mfa-a", "mfa-b", "mfa-b")):
            events.append({
                "timestamp": f"2026-10-27T09:0{minute}:00Z",
                "source_ip": "203.0.113.18",
                "username": "ana",
                "event": "mfa_failed",
                "system": system,
            })
        for minute, event_name, system in (
            (0, "login_failed", "login-a"),
            (1, "login_failed", "login-a"),
            (2, "login_failed", "login-a"),
            (3, "login_success", "login-b"),
        ):
            events.append({
                "timestamp": f"2026-10-27T09:0{minute}:00Z",
                "source_ip": "203.0.113.20",
                "username": "ana",
                "event": event_name,
                "system": system,
            })

        report = analyze(self._events(events), 10, 5, 5)

        self.assertEqual(report["alerts"], [])

    def test_alert_includes_system_name(self) -> None:
        events = self._events([{
            "timestamp": "2026-10-27T09:00:00Z",
            "source_ip": "203.0.113.19",
            "username": "former-user",
            "event": "login_success",
            "account_status": "disabled",
            "system": "corporate-idp",
        }])

        report = analyze(events, 10, 5, 5)
        alert = next(item for item in report["alerts"] if item["rule"] == "AUTH-004")

        self.assertEqual(alert["system"], "corporate-idp")

    def test_success_after_failures_includes_boundary_event(self) -> None:
        events = [
            {
                "timestamp": f"2026-10-27T09:{minute:02d}:00-03:00",
                "source_ip": "203.0.113.13",
                "username": "ana",
                "event": "login_failed",
            }
            for minute in (0, 3, 5)
        ]
        events.append({
            "timestamp": "2026-10-27T09:10:00-03:00",
            "source_ip": "203.0.113.13",
            "username": "ana",
            "event": "login_success",
        })

        report = analyze(self._events(events), 10, 5, 5)
        success_alert = next(
            item for item in report["alerts"] if item["rule"] == "AUTH-003"
        )

        self.assertEqual(len(success_alert["evidence"]), 4)
        self.assertEqual(success_alert["last_seen_utc"], "2026-10-27T12:10:00Z")

    def test_auth003_respects_source_order_for_identical_timestamps(self) -> None:
        timestamp = "2026-10-27T09:00:00Z"
        failures = [{
            "timestamp": timestamp,
            "source_ip": "203.0.113.15",
            "username": "ana",
            "event": "login_failed",
        } for _ in range(3)]
        success = {
            "timestamp": timestamp,
            "source_ip": "203.0.113.15",
            "username": "ana",
            "event": "login_success",
        }

        with_success_first = self._events([success, *failures])
        report = analyze(with_success_first, 10, 5, 5)
        self.assertNotIn("AUTH-003", {item["rule"] for item in report["alerts"]})

        with_success_last = self._events([*failures, success])
        report = analyze(with_success_last, 10, 5, 5)
        success_alert = next(
            item for item in report["alerts"] if item["rule"] == "AUTH-003"
        )
        self.assertEqual(
            [item["source_line"] for item in success_alert["evidence"]],
            [1, 2, 3, 4],
        )

    def test_failed_login_to_disabled_account_is_medium_severity(self) -> None:
        events = [{
            "timestamp": "2026-10-27T09:00:00Z",
            "source_ip": "203.0.113.30",
            "username": "former-user",
            "event": event_name,
            "account_status": "disabled",
        } for event_name in ("login_failed", "login_success")]

        report = analyze(self._events(events), 10, 5, 5)
        disabled_alerts = [
            item for item in report["alerts"] if item["rule"] == "AUTH-004"
        ]

        self.assertEqual(
            sorted(item["severity"] for item in disabled_alerts),
            ["high", "medium"],
        )
        self.assertEqual(
            report["summary"]["disabled_account_attempts"], len(disabled_alerts),
        )

    def test_consecutive_episodes_do_not_share_evidence(self) -> None:
        events = [{
            "timestamp": timestamp,
            "source_ip": "203.0.113.31",
            "username": "ana",
            "event": "login_failed",
        } for timestamp in (
            "2026-10-27T09:00:00Z", "2026-10-27T09:01:00Z",
            "2026-10-27T09:02:00Z", "2026-10-27T09:11:30Z",
            "2026-10-27T09:11:40Z", "2026-10-27T09:11:50Z",
        )]

        report = analyze(
            self._events(events), 10, 3, 5, success_after_failures_threshold=99,
        )
        episodes = [
            [item["source_line"] for item in alert["evidence"]]
            for alert in report["alerts"] if alert["rule"] == "AUTH-001"
        ]

        self.assertEqual(episodes, [[1, 2, 3], [4, 5, 6]])

    def test_rejects_non_positive_thresholds_when_called_as_library(self) -> None:
        with self.assertRaisesRegex(ValueError, "minutos da janela"):
            analyze([], 0, 5, 5)
        with self.assertRaisesRegex(ValueError, "limiares devem ser pelo menos 1"):
            analyze([], 10, 0, 5)
        with self.assertRaisesRegex(ValueError, "minutos da janela"):
            analyze([], 10**9, 5, 5)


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


def _run_cli(*args: str) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    with (
        contextlib.redirect_stdout(stdout),
        contextlib.redirect_stderr(stderr),
    ):
        try:
            code = main(list(args))
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 2
    return code, stdout.getvalue(), stderr.getvalue()


class RobustnessTests(unittest.TestCase):
    """Entradas hostis devem gerar erro limpo (código 2), nunca traceback."""

    def _cli_error(self, content: str | bytes, *extra: str) -> str:
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / "events.jsonl"
            if isinstance(content, bytes):
                input_path.write_bytes(content)
            else:
                input_path.write_text(content, encoding="utf-8")
            code, _, stderr = _run_cli("--input", str(input_path), *extra)
        self.assertEqual(code, 2, stderr)
        self.assertIn("Erro:", stderr)
        self.assertNotIn("Traceback", stderr)
        return stderr

    def test_deeply_nested_json(self) -> None:
        stderr = self._cli_error("[" * 200_000)
        self.assertIn("Linha 1", stderr)

    def test_moderately_nested_json(self) -> None:
        nested = '{"a":' * 5000 + "1" + "}" * 5000
        self._cli_error(nested)

    def test_timestamp_at_calendar_limits(self) -> None:
        for timestamp in (
            "0001-01-01T00:00:00+05:00",
            "9999-12-31T23:59:59-05:00",
            "1969-12-31T23:59:59Z",
        ):
            with self.subTest(timestamp=timestamp):
                stderr = self._cli_error(json.dumps(_event(timestamp=timestamp)))
                self.assertIn("Linha 1", stderr)

    def test_huge_integer_has_portuguese_message(self) -> None:
        line = json.dumps(_event())[:-1] + ',"x":1' + "0" * 5000 + "}"
        stderr = self._cli_error(line)
        self.assertIn("Linha 1: JSON inválido", stderr)

    def test_json_constants_are_rejected(self) -> None:
        line = json.dumps(_event())[:-1] + ',"x":NaN}'
        self.assertIn("Linha 1", self._cli_error(line))

    def test_lone_surrogate_is_rejected(self) -> None:
        line = json.dumps(_event())[:-1] + ',"device":"\\ud800"}'
        self.assertIn("surrogate", self._cli_error(line))

    def test_input_size_limit(self) -> None:
        stderr = self._cli_error(json.dumps(_event()) * 10, "--max-bytes", "50")
        self.assertIn("--max-bytes", stderr)

    def test_line_length_limit(self) -> None:
        line = json.dumps(_event(device="x" * 70_000))
        self.assertIn("excede o limite", self._cli_error(line))

    def test_invalid_utf8_and_binary_input(self) -> None:
        self._cli_error(b"\xff\xfe\x00garbage")
        self._cli_error(bytes(range(256)))

    def test_directory_as_input(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            code, _, stderr = _run_cli("--input", directory)
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", stderr)

    def test_missing_input_file(self) -> None:
        code, _, stderr = _run_cli("--input", "nao-existe.jsonl")
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", stderr)

    def test_out_of_range_cli_parameters(self) -> None:
        for option, value in (
            ("--window-minutes", "0"),
            ("--window-minutes", "99999999999"),
            ("--failure-threshold", "abc"),
            ("--future-tolerance-minutes", "-1"),
            ("--max-bytes", "0"),
        ):
            with self.subTest(option=option, value=value):
                code, _, stderr = _run_cli(
                    "--input", str(SAMPLE_EVENTS), option, value,
                )
                self.assertEqual(code, 2)
                self.assertNotIn("Traceback", stderr)

    def test_unexpected_exception_has_no_traceback(self) -> None:
        with patch("sentinela.cli.analyze", side_effect=RuntimeError("boom")):
            code, _, stderr = _run_cli("--input", str(SAMPLE_EVENTS))
        self.assertEqual(code, 3)
        self.assertIn("Erro inesperado (RuntimeError)", stderr)
        self.assertNotIn("Traceback", stderr)

    def test_keyboard_interrupt(self) -> None:
        with patch("sentinela.cli.analyze", side_effect=KeyboardInterrupt):
            code, _, _ = _run_cli("--input", str(SAMPLE_EVENTS))
        self.assertEqual(code, 130)

    def test_fuzzed_input_never_crashes(self) -> None:
        rng = random.Random(20261210)
        seeds = [
            line for line in SAMPLE_EVENTS.read_text(encoding="utf-8").splitlines()
            if line
        ] + [
            json.dumps(_event(
                system="vpn", device="d1", mfa=True, privileged=True,
                account_status="disabled", event_id="e-1",
            )),
        ]
        alphabet = '{}[]":,.-+eE0123456789Zz\\u \t\r\n\x00\u202e\ud7ff'
        for iteration in range(1500):
            lines: list[str] = []
            for _ in range(rng.randint(1, 8)):
                chars = list(rng.choice(seeds))
                for _ in range(rng.randint(0, 6)):
                    position = rng.randrange(len(chars) + 1)
                    action = rng.random()
                    if action < 0.4 and chars:
                        del chars[min(position, len(chars) - 1)]
                    elif action < 0.8:
                        chars.insert(position, rng.choice(alphabet))
                    else:
                        chars[position:position] = list(rng.choice(seeds))
                lines.append("".join(chars))
            content = "\n".join(lines).encode("utf-8", "surrogatepass")
            with self.subTest(iteration=iteration):
                try:
                    events = sentinela.parse_events(content)
                except ValueError:
                    continue
                report = analyze(
                    events, rng.randint(1, 60), rng.randint(1, 5),
                    rng.randint(1, 5),
                    success_after_failures_threshold=rng.randint(1, 5),
                    mfa_failure_threshold=rng.randint(1, 5),
                    mfa_fatigue_threshold=rng.randint(1, 5),
                    distributed_threshold=rng.randint(1, 5),
                )
                sentinela.render_json(report).encode("utf-8")
                sentinela.render_csv(report).encode("utf-8")


class TimestampTests(unittest.TestCase):
    def _parse(self, timestamp: str) -> str:
        events = sentinela.parse_events(
            json.dumps(_event(timestamp=timestamp)).encode("utf-8"),
        )
        return events[0]["_time"].isoformat()

    def test_accepts_common_iso_8601_variants(self) -> None:
        cases = {
            "2026-10-27T09:00:00Z": "2026-10-27T09:00:00+00:00",
            "2026-10-27t09:00:00z": "2026-10-27T09:00:00+00:00",
            "2026-10-27 06:00:00-03:00": "2026-10-27T09:00:00+00:00",
            "2026-10-27T06:00:00-0300": "2026-10-27T09:00:00+00:00",
            "2026-10-27T09:00Z": "2026-10-27T09:00:00+00:00",
            "2026-10-27T09:00:00.5Z": "2026-10-27T09:00:00.500000+00:00",
            "2026-10-27T09:00:00.123456789Z": "2026-10-27T09:00:00.123456+00:00",
            "2026-10-27T09:00:00,25+00:00": "2026-10-27T09:00:00.250000+00:00",
        }
        for timestamp, expected in cases.items():
            with self.subTest(timestamp=timestamp):
                self.assertEqual(self._parse(timestamp), expected)

    def test_rejects_invalid_timestamps(self) -> None:
        for timestamp in (
            "2026-02-30T09:00:00Z",
            "2026-10-27T24:00:00Z",
            "2026-10-27T09:00:60Z",
            "2026-10-27T09:00:00+24:00",
            "2026-10-27T09:00:00",
            "2026-10-27",
            "27/10/2026 09:00",
            "２０２６-10-27T09:00:00Z",
        ):
            with self.subTest(timestamp=timestamp):
                with self.assertRaisesRegex(ValueError, "Linha 1: timestamp"):
                    self._parse(timestamp)


class SensitiveDataTests(unittest.TestCase):
    def test_rejects_secrets_in_values_and_nested_keys(self) -> None:
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc"
        cases = (
            _event(device=jwt),
            _event(auth_method="password=hunter2"),
            _event(device="Bearer abcdefghijklmnopqrstuvwxyz"),
            _event(device="AKIAABCDEFGHIJKLMNOP"),
            _event(details={"nested": {"Senha": "x"}}),
            _event(details=[{"session_cookie": "x"}]),
        )
        for event in cases:
            with self.subTest(event=event):
                with self.assertRaisesRegex(ValueError, "Linha 1"):
                    sentinela.parse_events(json.dumps(event).encode("utf-8"))

    def test_common_values_are_not_false_positives(self) -> None:
        events = sentinela.parse_events(json.dumps(_event(
            auth_method="password", device="token-reader-01",
        )).encode("utf-8"))
        self.assertEqual(events[0]["auth_method"], "password")


class OutputSafetyTests(unittest.TestCase):
    def test_refuses_to_overwrite_without_force_and_writes_hash(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "report.json"
            sidecar = Path(directory) / "report.json.sha256"
            base = ("--input", str(SAMPLE_EVENTS), "--output", str(output_path))

            self.assertEqual(_run_cli(*base)[0], 0)
            content = output_path.read_bytes()
            digest, name = sidecar.read_text(encoding="utf-8").split()
            self.assertEqual(digest, hashlib.sha256(content).hexdigest())
            self.assertEqual(name, "report.json")

            code, _, stderr = _run_cli(*base)
            self.assertEqual(code, 2)
            self.assertIn("--force", stderr)
            self.assertEqual(output_path.read_bytes(), content)

            self.assertEqual(_run_cli(*base, "--force")[0], 0)
            self.assertEqual(
                sorted(path.name for path in Path(directory).iterdir()),
                ["report.json", "report.json.sha256"],
            )

    def test_failed_write_keeps_previous_report_and_leaves_no_temp_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "report.json"
            output_path.write_text("relatório anterior", encoding="utf-8")
            with patch("sentinela.output.os.replace", side_effect=OSError("disco cheio")):
                code, _, stderr = _run_cli(
                    "--input", str(SAMPLE_EVENTS),
                    "--output", str(output_path), "--force",
                )
            self.assertEqual(code, 2)
            self.assertIn("disco cheio", stderr)
            self.assertEqual(
                output_path.read_text(encoding="utf-8"), "relatório anterior",
            )
            self.assertEqual(
                [path.name for path in Path(directory).iterdir()],
                ["report.json"],
            )

    def test_unicode_spoofing_is_escaped_but_lossless(self) -> None:
        username = "admin\u202egnp.exe\u200b\x1b[31m"
        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / "events.jsonl"
            input_path.write_text(
                json.dumps(_event(username=username)), encoding="utf-8",
            )
            code, stdout, _ = _run_cli("--input", str(input_path))
            csv_code, csv_stdout, _ = _run_cli(
                "--input", str(input_path), "--format", "csv",
            )

        self.assertEqual((code, csv_code), (0, 0))
        for output in (stdout, csv_stdout):
            self.assertNotIn("\u202e", output)
            self.assertNotIn("\u200b", output)
            self.assertNotIn("\x1b", output)
        report = json.loads(stdout)
        self.assertEqual(report["alerts"][0]["rule"], "AUTH-011")
        self.assertEqual(report["alerts"][0]["evidence"][0]["username"], username)
        self.assertEqual(report["summary"]["unsafe_text_events"], 1)

    def test_stdout_json_is_valid(self) -> None:
        code, stdout, _ = _run_cli("--input", str(SAMPLE_EVENTS))
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout)["summary"]["total_events"], 11)


class PseudonymizationTests(unittest.TestCase):
    def test_replaces_identities_and_keeps_correlation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            key_path = Path(directory) / "chave.key"
            key_path.write_bytes(b"chave-secreta-de-teste-0123456789")
            code, stdout, _ = _run_cli(
                "--input", str(SAMPLE_EVENTS),
                "--pseudonymize-key-file", str(key_path),
            )

        self.assertEqual(code, 0)
        for identifier in ("ana", "bruno", "203.0.113.40", "198.51.100.25"):
            self.assertNotIn(f'"{identifier}"', stdout)
        report = json.loads(stdout)
        self.assertTrue(report["metadata"]["pseudonymized"])
        rules = {item["rule"] for item in report["alerts"]}
        self.assertEqual(rules, {"AUTH-001", "AUTH-002", "AUTH-003"})
        spray = next(item for item in report["alerts"] if item["rule"] == "AUTH-002")
        self.assertEqual(len(spray["accounts"]), 5)
        self.assertTrue(all(name.startswith("user-") for name in spray["accounts"]))

    def test_short_or_missing_key_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            key_path = Path(directory) / "chave.key"
            key_path.write_bytes(b"curta")
            for path in (key_path, Path(directory) / "inexistente.key"):
                with self.subTest(path=path.name):
                    code, _, stderr = _run_cli(
                        "--input", str(SAMPLE_EVENTS),
                        "--pseudonymize-key-file", str(path),
                    )
                    self.assertEqual(code, 2)
                    self.assertNotIn("Traceback", stderr)


class DetectionRuleTests(unittest.TestCase):
    NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)

    def _analyze(
        self,
        events: Sequence[Mapping[str, object]],
        future_tolerance_minutes: int = 5,
    ) -> list[Alert]:
        parsed = sentinela.parse_events(
            "\n".join(json.dumps(dict(event)) for event in events).encode("utf-8"),
        )
        report = analyze(
            parsed, 10, 5, 5, now=self.NOW,
            future_tolerance_minutes=future_tolerance_minutes,
        )
        return report["alerts"]

    def _rules(self, alerts: list[Alert]) -> list[str]:
        return [item["rule"] for item in alerts]

    def test_username_variants_cannot_evade_brute_force_rule(self) -> None:
        names = ("ana", "ANA", " Ana", "ａｎａ", "a\u200bna")
        alerts = self._analyze([
            _event(timestamp=_minute(minute), username=name)
            for minute, name in enumerate(names)
        ])
        brute_force = [item for item in alerts if item["rule"] == "AUTH-001"]
        self.assertEqual(len(brute_force), 1)
        self.assertEqual(brute_force[0]["username"], "ana")

    def test_privileged_account_raises_severity(self) -> None:
        alerts = self._analyze([
            _event(timestamp=_minute(minute), privileged=True)
            for minute in range(5)
        ])
        self.assertEqual(alerts[0]["rule"], "AUTH-001")
        self.assertEqual(alerts[0]["severity"], "high")
        self.assertTrue(alerts[0]["privileged_involved"])

    def test_privileged_login_without_mfa(self) -> None:
        alerts = self._analyze([
            _event(event="login_success", privileged=True, mfa=False),
            _event(event="login_success", privileged=True, mfa=True),
            _event(event="login_success", privileged=False, mfa=False),
        ])
        self.assertEqual(self._rules(alerts), ["AUTH-006"])

    def test_mfa_fatigue(self) -> None:
        events = [
            _event(
                timestamp=_minute(minute), event="mfa_failed",
                source_ip=f"203.0.113.{60 + minute}",
            )
            for minute in range(3)
        ]
        events.append(_event(timestamp=_minute(4), event="mfa_success"))
        alerts = self._analyze(events)
        self.assertEqual(self._rules(alerts), ["AUTH-007"])
        self.assertEqual(alerts[0]["observed_count"], 4)
        self.assertEqual(len(alerts[0]["source_ips"]), 4)

    def test_mfa_success_without_enough_failures_is_quiet(self) -> None:
        alerts = self._analyze([
            _event(timestamp=_minute(0), event="mfa_failed"),
            _event(timestamp=_minute(1), event="mfa_success"),
        ])
        self.assertEqual(alerts, [])

    def test_login_after_password_spraying(self) -> None:
        events = [
            _event(timestamp=_minute(minute), username=f"user-{minute}")
            for minute in range(5)
        ]
        events.append(_event(
            timestamp=_minute(6), username="user-9", event="login_success",
        ))
        alerts = self._analyze(events)
        self.assertEqual(self._rules(alerts), ["AUTH-002", "AUTH-008"])
        self.assertEqual(alerts[1]["severity"], "high")
        self.assertEqual(alerts[1]["username"], "user-9")
        self.assertEqual(len(alerts[1]["accounts"]), 5)

    def test_distributed_brute_force(self) -> None:
        alerts = self._analyze([
            _event(timestamp=_minute(minute), source_ip=f"198.51.100.{minute + 1}")
            for minute in range(5)
        ])
        self.assertEqual(self._rules(alerts), ["AUTH-009"])
        self.assertEqual(alerts[0]["source_ip"], "")
        self.assertEqual(len(alerts[0]["source_ips"]), 5)

    def test_future_events(self) -> None:
        alerts = self._analyze([
            _event(timestamp="2026-12-10T00:04:00Z"),
            _event(timestamp="2026-12-10T00:06:00Z"),
            _event(timestamp="2027-01-01T00:00:00Z"),
        ])
        self.assertEqual(self._rules(alerts), ["AUTH-010"])
        self.assertEqual(alerts[0]["observed_count"], 2)

    def test_future_tolerance_is_configurable(self) -> None:
        alerts = self._analyze(
            [_event(timestamp="2026-12-10T00:06:00Z")],
            future_tolerance_minutes=10,
        )
        self.assertEqual(alerts, [])

    def test_sample_file_alerts_are_stable(self) -> None:
        report = analyze(read_events(SAMPLE_EVENTS), 10, 5, 5, now=self.NOW)
        self.assertEqual(
            [item["rule"] for item in report["alerts"]],
            ["AUTH-001", "AUTH-003", "AUTH-002"],
        )


if __name__ == "__main__":
    unittest.main()
