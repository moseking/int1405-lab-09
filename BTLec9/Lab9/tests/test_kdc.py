import base64
import secrets
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from crypto_utils import CryptoError, open_json, random_nonce, seal_json
from kdc_server import KDC, KDCReplayStore
from protocol import KDC_FRESHNESS, REPLAY_LIMIT, ProtocolError, TICKET_LIFETIME
from resource_server import open_ticket


class KDCTests(unittest.TestCase):
    def setUp(self):
        self.now = 10_000
        self.client_key = secrets.token_bytes(32)
        self.reader_key = secrets.token_bytes(32)
        self.server_key = secrets.token_bytes(32)
        self.config = {"server_id": "Bob", "server_key": self.server_key}
        self.kdc_config = {
            **self.config, "client_keys": {"alice": self.client_key, "reader": self.reader_key},
        }
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db_path = Path(directory.name) / "kdc.sqlite3"
        self.replay_store = KDCReplayStore(self.db_path, clock=lambda: self.now)
        self.addCleanup(self.replay_store.close)
        self.kdc = KDC(self.kdc_config, self.replay_store)

    def request(self, **changes):
        claims = {"server_id": "Bob", "nonce": random_nonce(), "sent_at": self.now, **changes}
        box = seal_json(self.client_key, ["kdc-request", "alice"], claims)
        return {"client_id": "alice", "box": box}

    def issue(self, request=None):
        reply = self.kdc.issue(request if request is not None else self.request())
        return open_json(self.client_key, ["kdc-reply", "alice"], reply)

    def test_client_and_resource_receive_same_session_key(self):
        nonce = random_nonce()
        reply = self.issue(self.request(nonce=nonce))
        ticket = open_ticket(reply["ticket"], self.config, self.now)
        self.assertEqual(ticket["client_id"], "alice")
        self.assertEqual(ticket["server_id"], "Bob")
        self.assertEqual(ticket["session_key"], bytes.fromhex(reply["session_key"]))
        self.assertEqual(len(ticket["session_key"]), 32)
        self.assertEqual(reply["nonce"], nonce)
        self.assertEqual(ticket["issued_at"], self.now)
        self.assertEqual(ticket["expires_at"], self.now + TICKET_LIFETIME)

    def test_session_key_is_not_a_plaintext_response_field(self):
        wire = self.kdc.issue(self.request())
        self.assertEqual(set(wire), {"v", "iv", "ciphertext", "tag"})
        self.assertEqual(set(self.issue()["ticket"]), set(wire))

    def test_expired_ticket(self):
        ticket = self.issue()["ticket"]
        with self.assertRaises(ProtocolError):
            open_ticket(ticket, self.config, self.now + TICKET_LIFETIME)

    def test_ticket_timestamp_bounds(self):
        ticket = self.issue()["ticket"]
        with self.assertRaises(ProtocolError):
            open_ticket(ticket, self.config, self.now - 1)

    def test_modified_ticket(self):
        ticket = self.issue()["ticket"]
        tag = bytearray(base64.b64decode(ticket["tag"]))
        tag[0] ^= 1
        ticket["tag"] = base64.b64encode(tag).decode("ascii")
        with self.assertRaises(CryptoError):
            open_ticket(ticket, self.config, self.now)

    def test_malformed_ticket(self):
        with self.assertRaises(CryptoError):
            open_ticket({"ticket": "invalid"}, self.config, self.now)

    def test_signed_ticket_with_wrong_audience(self):
        claims = {
            "client_id": "alice", "server_id": "Other", "session_key": secrets.token_hex(32),
            "issued_at": self.now, "expires_at": self.now + TICKET_LIFETIME,
        }
        with self.assertRaises(ProtocolError):
            open_ticket(seal_json(self.server_key, ["ticket", "Bob"], claims), self.config, self.now)

    def test_signed_ticket_with_malformed_identity(self):
        claims = {
            "client_id": "invalid id", "server_id": "Bob", "session_key": secrets.token_hex(32),
            "issued_at": self.now, "expires_at": self.now + TICKET_LIFETIME,
        }
        with self.assertRaises(ProtocolError):
            open_ticket(seal_json(self.server_key, ["ticket", "Bob"], claims), self.config, self.now)

    def test_invalid_kdc_nonce(self):
        with self.assertRaises(ProtocolError):
            self.issue(self.request(nonce="not-a-nonce"))

    def test_missing_outer_and_inner_fields(self):
        with self.assertRaises(ProtocolError):
            self.issue({"client_id": "alice"})
        box = seal_json(self.client_key, ["kdc-request", "alice"], {"server_id": "Bob"})
        with self.assertRaises(ProtocolError):
            self.issue({"client_id": "alice", "box": box})

    def test_unknown_client_and_server(self):
        with self.assertRaises(ProtocolError):
            self.issue({**self.request(), "client_id": "unknown"})
        with self.assertRaises(ProtocolError):
            self.issue(self.request(server_id="Unknown"))

    def test_invalid_authentication_does_not_consume_nonce(self):
        request = self.request()
        wrong_key = secrets.token_bytes(32)
        bad_box = seal_json(wrong_key, ["kdc-request", "alice"],
                            open_json(self.client_key, ["kdc-request", "alice"], request["box"]))
        with self.assertRaises(CryptoError):
            self.issue({**request, "box": bad_box})
        self.issue(request)

    def test_expired_kdc_message_is_rejected_after_cache_cleanup(self):
        old = self.request()
        self.issue(old)
        self.now += KDC_FRESHNESS
        self.issue()
        with self.assertRaisesRegex(ProtocolError, "stale"):
            self.issue(old)

    def test_kdc_cache_is_bounded_and_does_not_evict_live_nonces(self):
        request = self.request()
        with patch("kdc_server.REPLAY_LIMIT", 1):
            self.issue(request)
            with self.assertRaises(ProtocolError):
                self.issue()
            with self.assertRaises(ProtocolError):
                self.issue(request)
            self.now += KDC_FRESHNESS
            self.issue()

    def test_duplicate_kdc_nonce_concurrently_accepted_only_once(self):
        request = self.request()

        def attempt(_):
            try:
                self.issue(request)
            except ProtocolError:
                return False
            return True

        with ThreadPoolExecutor(max_workers=8) as workers:
            self.assertEqual(sum(workers.map(attempt, range(8))), 1)

    def test_distinct_nonces_from_same_client_are_recorded(self):
        nonces = ("a" * 32, "b" * 32)
        for nonce in nonces:
            self.assertEqual(self.issue(self.request(nonce=nonce))["nonce"], nonce)
        rows = self.replay_store.db.execute(
            "SELECT client_id, nonce, expires_at FROM kdc_replay ORDER BY nonce"
        ).fetchall()
        self.assertEqual(rows, [("alice", nonce, self.now + KDC_FRESHNESS) for nonce in nonces])

    def test_same_nonce_from_two_authenticated_clients(self):
        nonce = random_nonce()
        self.assertEqual(self.issue(self.request(nonce=nonce))["nonce"], nonce)
        reader_request = {
            "client_id": "reader",
            "box": seal_json(self.reader_key, ["kdc-request", "reader"], {
                "server_id": "Bob", "nonce": nonce, "sent_at": self.now,
            }),
        }
        box = self.kdc.issue(reader_request)
        reply = open_json(self.reader_key, ["kdc-reply", "reader"], box)
        self.assertEqual((reply["client_id"], reply["nonce"]), ("reader", nonce))
        with self.assertRaisesRegex(ProtocolError, "replayed"):
            self.kdc.issue(reader_request)

    def test_expiry_cleanup_keeps_unexpired_nonce(self):
        expired, active = "a" * 32, "b" * 32
        self.issue(self.request(nonce=expired))
        self.now += 1
        active_request = self.request(nonce=active)
        self.issue(active_request)
        self.now += KDC_FRESHNESS - 1
        with self.assertRaisesRegex(ProtocolError, "replayed"):
            self.issue(active_request)
        rows = self.replay_store.db.execute("SELECT nonce FROM kdc_replay").fetchall()
        self.assertEqual(rows, [(active,)])
        self.assertEqual(self.issue(self.request(nonce=expired))["nonce"], expired)

    def test_default_capacity_preserves_live_records_and_recovers_after_expiry(self):
        with self.replay_store.db as db:
            db.executemany("INSERT INTO kdc_replay VALUES (?, ?, ?)", (
                ("alice", f"{index:032x}", self.now + (1 if index == 0 else KDC_FRESHNESS))
                for index in range(REPLAY_LIMIT)
            ))
        request = self.request(nonce="f" * 32)
        with self.assertRaisesRegex(ProtocolError, "cache full"):
            self.issue(request)
        self.assertEqual(self.replay_store.db.execute("SELECT COUNT(*) FROM kdc_replay").fetchone(),
                         (10_000,))
        self.now += 1
        self.assertEqual(self.issue(request)["nonce"], "f" * 32)
        self.assertEqual(self.replay_store.db.execute("SELECT COUNT(*) FROM kdc_replay").fetchone(),
                         (10_000,))
        with self.assertRaisesRegex(ProtocolError, "cache full"):
            self.issue(self.request(nonce="e" * 32))

    def test_two_connections_to_same_db_admit_only_one_request(self):
        second_store = KDCReplayStore(self.db_path, clock=lambda: self.now)
        self.addCleanup(second_store.close)
        request = self.request()
        barrier = threading.Barrier(2, timeout=5)

        def attempt(kdc):
            barrier.wait()
            try:
                kdc.issue(request)
            except ProtocolError as error:
                self.assertRegex(str(error), "replayed")
                return False
            return True

        with ThreadPoolExecutor(max_workers=2) as workers:
            outcomes = workers.map(attempt, (self.kdc, KDC(self.kdc_config, second_store)))
            self.assertEqual(sum(outcomes), 1)
        self.assertEqual(self.replay_store.db.execute("SELECT COUNT(*) FROM kdc_replay").fetchone(),
                         (1,))

    def test_read_only_database_rejects_before_generating_ticket(self):
        request = self.request()
        self.replay_store.db.execute("PRAGMA query_only = ON")
        with patch("kdc_server.secrets.token_hex") as generate_key:
            with self.assertRaisesRegex(ProtocolError, "storage unavailable"):
                self.issue(request)
            generate_key.assert_not_called()
        self.replay_store.db.execute("PRAGMA query_only = OFF")
        self.issue(request)
        with self.assertRaisesRegex(ProtocolError, "replayed"):
            self.issue(request)

    def test_sqlite_insert_error_rolls_back_cleanup_and_rejects_ticket(self):
        expired = "c" * 32
        self.issue(self.request(nonce=expired))
        self.now += KDC_FRESHNESS
        self.replay_store.db.executescript("""
            CREATE TRIGGER reject_insert BEFORE INSERT ON kdc_replay
            BEGIN SELECT RAISE(ABORT, 'synthetic SQLite write error'); END;
        """)
        request = self.request()
        with self.assertRaisesRegex(ProtocolError, "storage unavailable") as failure:
            self.issue(request)
        self.assertIsInstance(failure.exception.__cause__, sqlite3.IntegrityError)
        self.assertEqual(self.replay_store.db.execute("SELECT nonce FROM kdc_replay").fetchall(),
                         [(expired,)])
        self.replay_store.db.execute("DROP TRIGGER reject_insert")
        self.issue(request)
