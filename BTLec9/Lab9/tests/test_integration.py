import base64
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from client import open_channel, request_session
from config import init_demo, load_config
from crypto_utils import derive_channel_key, json_bytes, open_json, random_nonce, seal_json
from protocol import HEADER, KDC_FRESHNESS, MAX_FRAME, ProtocolError, connect, receive, send, tcp_service

LAB = Path(__file__).resolve().parents[1]


class ServiceProcess:
    def __init__(self, script, directory, *args, cwd=LAB):
        self.directory = directory
        self.cwd = cwd
        self.command = [sys.executable, "-B", str(LAB / script), "--port", "0", *map(str, args)]
        self.log = directory / f"{script}.log"
        self.process = None
        self.port = None

    def start(self):
        with self.log.open("wb") as trace:
            self.process = subprocess.Popen(
                self.command, cwd=self.cwd, stdout=trace, stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
            )
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            lines = self.log.read_text(encoding="utf-8").splitlines()
            for line in lines:
                if "listening on 127.0.0.1:" in line:
                    self.port = int(line.rsplit(":", 1)[1])
                    return
            if self.process.poll() is not None:
                break
            time.sleep(0.025)
        raise RuntimeError(f"service failed to start: {self.log.read_text(encoding='utf-8')}")

    def stop(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.kill()
            self.process.wait(timeout=5)


class IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.path = Path(directory.name)
        cls.config = cls.path / "config"
        init_demo(cls.config)
        cls.alice = load_config(cls.config / "alice.json", "client")
        cls.reader = load_config(cls.config / "reader.json", "client")
        cls.kdc = ServiceProcess(
            "kdc_server.py", cls.path, "--config", cls.config / "kdc.json",
            "--db", cls.path / "kdc.sqlite3",
        )
        cls.resource = ServiceProcess(
            "resource_server.py", cls.path, "--config", cls.config / "resource.json",
            "--db", cls.path / "resource.sqlite3",
        )
        cls.addClassCleanup(cls.kdc.stop)
        cls.addClassCleanup(cls.resource.stop)
        cls.kdc.start()
        cls.resource.start()

    def grant(self, client=None):
        return request_session(client or self.alice, self.kdc.port)

    def request(self, **changes):
        return {
            "op": "write", "key": "ReplayFixture", "value": 500,
            "nonce": random_nonce(), "request_id": random_nonce(), **changes,
        }

    def exchange(self, channel, request):
        send(channel.sock, seal_json(channel.key, "rpc-request", request))
        return open_json(channel.key, "rpc-response", receive(channel.sock))

    def test_cli_write_then_read_with_three_independent_processes(self):
        def run(name, *commands, exit_code=0):
            result = subprocess.run([
                sys.executable, "-B", str(LAB / "client.py"),
                "--config", str(self.config / f"{name}.json"),
                "--kdc-port", str(self.kdc.port), "--resource-port", str(self.resource.port),
                *commands,
            ], cwd=LAB, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, exit_code, result.stdout + result.stderr)
            self.assertIn("Secure channel established", result.stdout)
            return json.loads(result.stdout.splitlines()[-1].removeprefix("[CLIENT] "))

        self.assertNotEqual(self.kdc.process.pid, self.resource.process.pid)
        self.assertNotIn(os.getpid(), (self.kdc.process.pid, self.resource.process.pid))
        self.assertEqual(run("alice", "write", "Balance", "500", "--integer"), {"ok": True, "value": 500})
        self.assertEqual(run("reader", "read", "Balance"), {"ok": True, "value": 500})
        denied = run("reader", "write", "Balance", "900", "--integer", exit_code=1)
        self.assertEqual(denied, {"ok": False, "error": "forbidden"})
        self.assertEqual(run("alice", "read", "Balance"), {"ok": True, "value": 500})

    def test_read_and_write_over_same_channel(self):
        with open_channel(self.grant(), self.resource.port) as channel:
            self.assertEqual(channel.call("write", "Shared", value="dữ liệu")["value"], "dữ liệu")
            self.assertEqual(channel.call("read", "Shared"), {"ok": True, "value": "dữ liệu"})

    def test_read_missing_key(self):
        with open_channel(self.grant(), self.resource.port) as channel:
            self.assertEqual(channel.call("read", "Missing" + random_nonce()[:8]),
                             {"ok": False, "error": "not_found"})

    def test_invalid_params_do_not_consume_request_identifiers(self):
        request = self.request(key="bad key")
        with open_channel(self.grant(), self.resource.port) as channel:
            self.assertEqual(self.exchange(channel, request)["error"], "invalid_params")
            self.assertTrue(self.exchange(channel, {**request, "key": "Corrected"})["ok"])
            self.assertEqual(channel.call("write", "Balance", value=["invalid"])["error"], "invalid_params")
            self.assertEqual(channel.call("unknown", "Balance")["error"], "invalid_params")

    def test_read_only_client_cannot_write(self):
        with open_channel(self.grant(), self.resource.port) as writer:
            writer.call("write", "Protected", value=500)
        with open_channel(self.grant(self.reader), self.resource.port) as channel:
            self.assertEqual(channel.call("write", "Protected", value=900)["error"], "forbidden")
            self.assertEqual(channel.call("read", "Protected")["value"], 500)

    def test_rpc_without_authentication(self):
        with connect(self.resource.port) as sock:
            send(sock, {"op": "read", "key": "Balance"})
            with self.assertRaises(ProtocolError):
                receive(sock)

    def test_ticket_signed_only_with_client_key_is_rejected(self):
        grant = self.grant()
        claims = {k: grant[k] for k in ("client_id", "server_id", "issued_at", "expires_at")}
        claims["session_key"] = grant["session_key"].hex()
        grant["ticket"] = seal_json(self.alice["client_key"], ["ticket", grant["server_id"]], claims)
        with self.assertRaisesRegex(ProtocolError, "peer rejected"):
            with open_channel(grant, self.resource.port):
                self.fail("client key was trusted as ticket issuer")

    def test_expired_authenticated_ticket_over_tcp(self):
        grant = self.grant()
        # A trusted fixture signs an otherwise valid expired ticket, without sleeping 300 s.
        resource = load_config(self.config / "resource.json", "resource")
        claims = {"client_id": "alice", "server_id": grant["server_id"],
                  "session_key": grant["session_key"].hex(),
                  "issued_at": grant["issued_at"] - 301, "expires_at": grant["issued_at"] - 1}
        grant["ticket"] = seal_json(resource["server_key"], ["ticket", grant["server_id"]], claims)
        with self.assertRaisesRegex(ProtocolError, "peer rejected"):
            with open_channel(grant, self.resource.port):
                self.fail("expired ticket accepted")

    def test_valid_ticket_wrong_session_key_over_tcp(self):
        grant = self.grant()
        grant["session_key"] = self.grant()["session_key"]
        with self.assertRaisesRegex(ProtocolError, "peer rejected"):
            with open_channel(grant, self.resource.port):
                self.fail("mismatched session accepted")

    def test_invalid_rpc_nonce_does_not_write(self):
        with open_channel(self.grant(), self.resource.port) as channel:
            with self.assertRaisesRegex(ProtocolError, "peer rejected"):
                self.exchange(channel, self.request(key="BadNonce", nonce="short"))
        with open_channel(self.grant(), self.resource.port) as channel:
            self.assertEqual(channel.call("read", "BadNonce")["error"], "not_found")

    def test_missing_read_still_commits_replay_record(self):
        request = self.request(key="MissingRead", op="read")
        del request["value"]
        with open_channel(self.grant(), self.resource.port) as channel:
            self.assertEqual(self.exchange(channel, request)["error"], "not_found")
            self.assertEqual(self.exchange(channel, request)["error"], "replay")

    def test_wrong_server_challenge_response(self):
        grant = self.grant()
        client_nonce = random_nonce()
        session_key = grant["session_key"]
        with connect(self.resource.port) as sock:
            send(sock, {"ticket": grant["ticket"],
                        "box": seal_json(session_key, "resource-hello", {"client_nonce": client_nonce})})
            challenge = open_json(session_key, ["resource-challenge", client_nonce], receive(sock))
            channel_key = derive_channel_key(session_key, client_nonce, challenge["server_nonce"])
            send(sock, seal_json(channel_key, "resource-proof", {"server_nonce": random_nonce()}))
            with self.assertRaises(ProtocolError):
                receive(sock)

    def test_missing_hmac_does_not_execute_or_reserve_request(self):
        request = self.request(key="MissingMac")
        grant = self.grant()
        with open_channel(grant, self.resource.port) as channel:
            envelope = seal_json(channel.key, "rpc-request", request)
            del envelope["tag"]
            send(channel.sock, envelope)
            with self.assertRaises(ProtocolError):
                receive(channel.sock)
        with open_channel(grant, self.resource.port) as channel:
            self.assertEqual(channel.call("read", "MissingMac")["error"], "not_found")
            self.assertTrue(self.exchange(channel, request)["ok"])

    def test_oversized_frame_rejected_without_disrupting_service(self):
        with connect(self.resource.port) as sock:
            sock.sendall(HEADER.pack(MAX_FRAME + 1))
            with self.assertRaises(ProtocolError):
                receive(sock)
        with open_channel(self.grant(), self.resource.port) as channel:
            self.assertTrue(channel.call("write", "AfterLarge", value=1)["ok"])

    def test_malformed_json_frame(self):
        payload = b'{"box":}'
        with connect(self.kdc.port) as sock:
            sock.sendall(HEADER.pack(len(payload)) + payload)
            with self.assertRaises(ProtocolError):
                receive(sock)
        self.assertEqual(self.grant()["client_id"], "alice")

    def test_client_disconnect_during_authenticated_frame(self):
        with open_channel(self.grant(), self.resource.port) as channel:
            whole = json_bytes(seal_json(channel.key, "rpc-request", self.request(key="PartialWrite")))
            channel.sock.sendall(HEADER.pack(len(whole)) + whole[:len(whole) // 2])
        with open_channel(self.grant(), self.resource.port) as channel:
            self.assertEqual(channel.call("read", "PartialWrite")["error"], "not_found")

    def test_kdc_timeout_when_connected_peer_is_silent(self):
        finished = threading.Event()
        with tcp_service(0, lambda sock: finished.wait(2)) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                with patch("protocol.TIMEOUT", 0.1), self.assertRaisesRegex(ProtocolError, "receive"):
                    request_session(self.alice, server.server_address[1])
            finally:
                finished.set()
                server.shutdown()
                thread.join()

    def test_kdc_disconnect_without_reply(self):
        def close_after_request(sock):
            receive(sock)

        with tcp_service(0, close_after_request) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                with self.assertRaisesRegex(ProtocolError, "closed"):
                    request_session(self.alice, server.server_address[1])
            finally:
                server.shutdown()
                thread.join()

    def test_kdc_shutdown_fails_new_request_but_existing_rpc_works(self):
        with open_channel(self.grant(), self.resource.port) as channel:
            self.kdc.stop()
            try:
                with self.assertRaises(ProtocolError):
                    request_session(self.alice, self.kdc.port, timeout=0.4)
                self.assertTrue(channel.call("write", "DuringKDCStop", value=1)["ok"])
            finally:
                self.kdc.start()

    def test_concurrent_clients_receive_distinct_session_keys_and_write(self):
        def call(index):
            grant = self.grant()
            with open_channel(grant, self.resource.port) as channel:
                key = f"Concurrent{index}"
                written = channel.call("write", key, value=index)
                read = channel.call("read", key)
            return grant["session_key"], written, read

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(call, range(8)))
        self.assertEqual(len({key for key, _, _ in results}), 8)
        for index, (_, written, read) in enumerate(results):
            self.assertEqual(written, {"ok": True, "value": index})
            self.assertEqual(read, written)

    def test_exact_ciphertext_replay_on_same_connection(self):
        request = self.request()
        with open_channel(self.grant(), self.resource.port) as channel:
            envelope = seal_json(channel.key, "rpc-request", request)
            send(channel.sock, envelope)
            self.assertTrue(open_json(channel.key, "rpc-response", receive(channel.sock))["ok"])
            send(channel.sock, envelope)
            self.assertEqual(open_json(channel.key, "rpc-response", receive(channel.sock))["error"], "replay")

    def test_nonce_and_request_id_replay_across_connections(self):
        request = self.request(key="AcrossConnections")
        with open_channel(self.grant(), self.resource.port) as first:
            self.assertTrue(self.exchange(first, request)["ok"])
        with open_channel(self.grant(), self.resource.port) as second:
            same_nonce = self.request(key=request["key"], nonce=request["nonce"], value=501)
            same_id = self.request(key=request["key"], request_id=request["request_id"], value=502)
            self.assertEqual(self.exchange(second, same_nonce)["error"], "replay")
            self.assertEqual(self.exchange(second, same_id)["error"], "replay")
            self.assertEqual(second.call("read", request["key"])["value"], 500)

    def test_same_request_concurrently_on_distinct_connections(self):
        request = self.request(key="ConcurrentReplay")
        barrier = threading.Barrier(2, timeout=5)

        def call(_):
            with open_channel(self.grant(), self.resource.port) as channel:
                barrier.wait()
                return self.exchange(channel, request)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(call, range(2)))
        self.assertEqual(sorted(r["ok"] for r in results), [False, True])
        self.assertEqual([r["error"] for r in results if not r["ok"]], ["replay"])

    def test_modified_ciphertext_with_known_request_id_is_rejected(self):
        request = self.request()
        grant = self.grant()
        with open_channel(grant, self.resource.port) as channel:
            envelope = seal_json(channel.key, "rpc-request", request)
            send(channel.sock, envelope)
            self.assertTrue(open_json(channel.key, "rpc-response", receive(channel.sock))["ok"])
            ciphertext = bytearray(base64.b64decode(envelope["ciphertext"]))
            ciphertext[0] ^= 1
            envelope["ciphertext"] = base64.b64encode(ciphertext).decode("ascii")
            send(channel.sock, envelope)
            with self.assertRaises(ProtocolError):
                receive(channel.sock)

    def test_wire_replay_rejected_on_fresh_channel(self):
        grant = self.grant()
        with open_channel(grant, self.resource.port) as first:
            envelope = seal_json(first.key, "rpc-request", self.request())
            send(first.sock, envelope)
            self.assertTrue(open_json(first.key, "rpc-response", receive(first.sock))["ok"])
        with open_channel(grant, self.resource.port) as second:
            send(second.sock, envelope)
            with self.assertRaises(ProtocolError):
                receive(second.sock)

    def test_abrupt_resource_restart_preserves_replay_state(self):
        grant = self.grant()
        request = self.request(key="Persistent")
        with open_channel(grant, self.resource.port) as channel:
            self.assertTrue(self.exchange(channel, request)["ok"])
            self.resource.stop()
            try:
                with self.assertRaises(ProtocolError):
                    channel.call("read", "Persistent")
            finally:
                self.resource.start()
        with open_channel(grant, self.resource.port) as channel:
            self.assertEqual(self.exchange(channel, request)["error"], "replay")
            self.assertEqual(channel.call("read", "Persistent")["value"], 500)

    def authenticated_kdc_request(self, nonce, sent_at):
        client_id = self.alice["client_id"]
        return {
            "client_id": client_id,
            "box": seal_json(self.alice["client_key"], ["kdc-request", client_id], {
                "server_id": self.alice["server_id"], "nonce": nonce, "sent_at": sent_at,
            }),
        }

    def exchange_with_kdc(self, request):
        with connect(self.kdc.port) as sock:
            send(sock, request)
            box = receive(sock)
        return open_json(self.alice["client_key"], ["kdc-reply", self.alice["client_id"]], box)

    def test_kdc_creates_default_database_on_first_start(self):
        root = self.path / "first-start"
        config = root / ".lab9"
        init_demo(config)
        db_path = config / "kdc.sqlite3"
        self.assertFalse(db_path.exists())
        kdc = ServiceProcess("kdc_server.py", root, cwd=root)
        self.addCleanup(kdc.stop)
        kdc.start()
        self.assertTrue(db_path.is_file())
        alice = load_config(config / "alice.json", "client")
        self.assertEqual(request_session(alice, kdc.port)["client_id"], "alice")

    def test_kdc_rejects_same_request_after_abrupt_restart_with_existing_database(self):
        nonce, sent_at = random_nonce(), int(time.time())
        request = self.authenticated_kdc_request(nonce, sent_at)
        self.assertEqual(self.exchange_with_kdc(request)["nonce"], nonce)
        self.kdc.stop()
        self.kdc.start()

        self.assertLess(int(time.time()), sent_at + KDC_FRESHNESS)
        with self.assertRaisesRegex(ProtocolError, "peer rejected"):
            self.exchange_with_kdc(request)
        self.assertEqual(self.grant()["client_id"], "alice")

    def test_kdc_accepts_one_of_two_concurrent_duplicate_requests(self):
        nonce = random_nonce()
        request = self.authenticated_kdc_request(nonce, int(time.time()))
        barrier = threading.Barrier(2, timeout=5)

        def attempt(_):
            barrier.wait()
            try:
                reply = self.exchange_with_kdc(request)
            except ProtocolError as error:
                self.assertRegex(str(error), "peer rejected")
                return False
            self.assertEqual(reply["nonce"], nonce)
            return True

        with ThreadPoolExecutor(max_workers=2) as workers:
            self.assertEqual(sum(workers.map(attempt, range(2))), 1)

    def test_unregistered_client_with_well_formed_identity_never_gets_ticket(self):
        unregistered = {**self.alice, "client_id": "unregistered"}
        with self.assertRaisesRegex(ProtocolError, "peer rejected"):
            self.grant(unregistered)

    def test_registered_client_with_wrong_key_never_gets_ticket(self):
        wrong_key = {**self.alice, "client_key": self.reader["client_key"]}
        with self.assertRaisesRegex(ProtocolError, "peer rejected"):
            self.grant(wrong_key)

    def test_resource_rejects_self_reported_writer_identity(self):
        with open_channel(self.grant(self.reader), self.resource.port) as channel:
            result = channel.call("write", "ClaimedWriter", value=900, client_id="alice")
            self.assertEqual(result["error"], "invalid_params")
            self.assertEqual(channel.call("write", "ClaimedWriter", value=900)["error"], "forbidden")
            self.assertEqual(channel.call("read", "ClaimedWriter")["error"], "not_found")


if __name__ == "__main__":
    unittest.main()
