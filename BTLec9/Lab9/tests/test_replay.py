import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from crypto_utils import random_nonce
from protocol import ProtocolError, TICKET_LIFETIME
from resource_server import ResourceStore


class ReplayTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "resource.sqlite3"
        self.now = 10_000
        self.ticket = {
            "client_id": "alice", "issued_at": self.now, "expires_at": self.now + TICKET_LIFETIME,
        }
        self.store = ResourceStore(self.path, clock=lambda: self.now, capacity=4)
        self.addCleanup(self.store.close)

    def request(self, **changes):
        return {
            "op": "write", "key": "Balance", "value": 500,
            "nonce": random_nonce(), "request_id": random_nonce(), **changes,
        }

    def execute(self, request):
        return self.store.execute(self.ticket, request)

    def test_fresh_random_nonces_are_accepted(self):
        self.assertEqual(self.execute(self.request())["value"], 500)
        self.assertEqual(self.execute(self.request(value=600))["value"], 600)

    def test_exact_duplicate(self):
        request = self.request()
        self.assertTrue(self.execute(request)["ok"])
        self.assertEqual(self.execute(request)["error"], "replay")

    def test_same_nonce_with_different_payload_and_id(self):
        request = self.request()
        self.assertTrue(self.execute(request)["ok"])
        self.assertEqual(self.execute(self.request(nonce=request["nonce"], value=123))["error"], "replay")
        read = {"op": "read", "key": "Balance", "nonce": random_nonce(), "request_id": random_nonce()}
        self.assertEqual(self.execute(read)["value"], 500)

    def test_same_id_with_different_nonce(self):
        request = self.request()
        self.assertTrue(self.execute(request)["ok"])
        self.assertEqual(self.execute(self.request(request_id=request["request_id"]))["error"], "replay")

    def test_nonce_scope_is_per_client(self):
        request = self.request()
        self.assertTrue(self.execute(request)["ok"])
        outcome = self.store.execute({**self.ticket, "client_id": "other"}, request)
        self.assertTrue(outcome["ok"])

    def test_same_request_from_two_threads_accepted_once(self):
        request = self.request()
        barrier = threading.Barrier(2, timeout=5)

        def write(_):
            barrier.wait()
            return self.execute(request)["ok"]

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(write, range(2))), 1)

    def test_replay_and_resource_write_persist_after_reopen(self):
        request = self.request()
        self.assertTrue(self.execute(request)["ok"])
        reopened = ResourceStore(self.path, clock=lambda: self.now)
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.execute(self.ticket, request)["error"], "replay")
        read = {"op": "read", "key": "Balance", "nonce": random_nonce(), "request_id": random_nonce()}
        self.assertEqual(reopened.execute(self.ticket, read)["value"], 500)

    def test_expired_cache_entry_old_ticket_still_invalid(self):
        request = self.request()
        self.assertTrue(self.execute(request)["ok"])
        self.now += TICKET_LIFETIME
        with self.assertRaises(ProtocolError):
            self.execute(request)
        fresh = {**self.ticket, "issued_at": self.now, "expires_at": self.now + TICKET_LIFETIME}
        self.assertTrue(self.store.execute(fresh, request)["ok"])
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM replay").fetchone()[0], 1)

    def test_capacity_refuses_fresh_work_without_evicting_live_entries(self):
        first = self.request()
        self.assertTrue(self.execute(first)["ok"])
        for _ in range(3):
            self.assertTrue(self.execute(self.request())["ok"])
        self.assertEqual(self.execute(self.request())["error"], "busy")
        self.assertEqual(self.execute(first)["error"], "replay")
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM replay").fetchone()[0], 4)

    def test_storage_error_rolls_back_replay_registration(self):
        request = self.request()
        self.store.db.executescript("""
            CREATE TRIGGER fail_write BEFORE INSERT ON resources
            BEGIN SELECT RAISE(FAIL, 'synthetic storage failure'); END;
        """)
        with self.assertRaises(sqlite3.IntegrityError):
            self.execute(request)
        self.store.db.execute("DROP TRIGGER fail_write")
        self.assertTrue(self.execute(request)["ok"])
