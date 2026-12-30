"""Validate service tickets, authenticate the client and serve secure RPC."""

import argparse
import re
import sqlite3
import threading
import time
from contextlib import closing

from config import DEFAULT_DIR, RESOURCE_PORT, identity, load_config
from crypto_utils import (
    CryptoError, decode_key, derive_channel_key, json_bytes, open_json, parse_json,
    random_nonce, seal_json,
)
from protocol import (
    REPLAY_LIMIT, ProtocolError, check_lifetime, fields, receive, require_nonce,
    run_service, send,
)


def open_ticket(envelope, config, now):
    ticket = open_json(config["server_key"], ["ticket", config["server_id"]], envelope)
    fields(ticket, "client_id", "server_id", "session_key", "issued_at", "expires_at")
    identity(ticket["client_id"])
    if ticket["server_id"] != config["server_id"]:
        raise ProtocolError("wrong ticket audience")
    check_lifetime(ticket["issued_at"], ticket["expires_at"], now)
    ticket["session_key"] = decode_key(ticket["session_key"])
    return ticket


class ResourceStore:
    """Persist the RPC deduplication record and the resource operation together."""

    def __init__(self, path, clock=time.time, capacity=REPLAY_LIMIT):
        self.db = sqlite3.connect(path, timeout=2, check_same_thread=False)
        self.lock = threading.Lock()
        self.clock = clock
        self.capacity = capacity
        try:
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS replay (
                    client_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    request_id TEXT NOT NULL,
                    expires INTEGER NOT NULL,
                    PRIMARY KEY (client_id, nonce),
                    UNIQUE (client_id, request_id)
                );
                CREATE INDEX IF NOT EXISTS replay_expiry ON replay (expires);
                CREATE TABLE IF NOT EXISTS resources (
                    key TEXT PRIMARY KEY,
                    value BLOB NOT NULL
                );
            """)
        except sqlite3.Error:
            self.db.close()
            raise

    def close(self):
        self.db.close()

    def execute(self, ticket, request):
        client_id = ticket["client_id"]
        nonce, request_id = request["nonce"], request["request_id"]
        with self.lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            now = int(self.clock())
            check_lifetime(ticket["issued_at"], ticket["expires_at"], now)
            self.db.execute("DELETE FROM replay WHERE expires <= ?", (now,))
            try:
                self.db.execute(
                    "INSERT INTO replay VALUES (?, ?, ?, ?)",
                    (client_id, nonce, request_id, ticket["expires_at"]),
                )
            except sqlite3.IntegrityError:
                return {"ok": False, "error": "replay"}
            if self.db.execute("SELECT COUNT(*) FROM replay").fetchone()[0] > self.capacity:
                self.db.execute(
                    "DELETE FROM replay WHERE client_id = ? AND nonce = ?", (client_id, nonce)
                )
                return {"ok": False, "error": "busy"}

            key = request["key"]
            if request["op"] == "write":
                self.db.execute(
                    "INSERT INTO resources VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (key, json_bytes(request["value"])),
                )
                return {"ok": True, "value": request["value"]}
            row = self.db.execute("SELECT value FROM resources WHERE key = ?", (key,)).fetchone()
            if row is None:
                return {"ok": False, "error": "not_found"}
            return {"ok": True, "value": parse_json(row[0])}


def rpc_error(request, can_write):
    op = request.get("op")
    key = request.get("key")
    if op not in ("read", "write"):
        return "invalid_params"
    expected = {"op", "key", "nonce", "request_id"}
    if op == "write":
        expected.add("value")
    if request.keys() != expected:
        return "invalid_params"
    if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,63}", key):
        return "invalid_params"
    if op == "write":
        value = request["value"]
        if type(value) is int and -(2**63) <= value < 2**63:
            return None if can_write else "forbidden"
        if not isinstance(value, str):
            return "invalid_params"
        try:
            if len(value.encode("utf-8")) > 4096:
                return "invalid_params"
        except UnicodeError:
            return "invalid_params"
        if not can_write:
            return "forbidden"
    return None


class ResourceServer:
    def __init__(self, config, store):
        self.config = config
        self.store = store

    def authenticate(self, sock):
        hello = receive(sock)
        fields(hello, "ticket", "box")
        ticket = open_ticket(hello["ticket"], self.config, int(self.store.clock()))
        session_key = ticket["session_key"]
        proof = open_json(session_key, "resource-hello", hello["box"])
        fields(proof, "client_nonce")
        client_nonce = require_nonce(proof["client_nonce"])
        server_nonce = random_nonce()
        send(sock, seal_json(session_key, ["resource-challenge", client_nonce], {
            "server_nonce": server_nonce,
        }))
        channel_key = derive_channel_key(session_key, client_nonce, server_nonce)
        answer = open_json(channel_key, "resource-proof", receive(sock))
        fields(answer, "server_nonce")
        if answer["server_nonce"] != server_nonce:
            raise ProtocolError("invalid challenge response")
        check_lifetime(ticket["issued_at"], ticket["expires_at"], int(self.store.clock()))
        send(sock, seal_json(channel_key, "resource-ready", {"ready": True}))
        print("[SERVER] Ticket verified and nonce challenge completed", flush=True)
        return ticket, channel_key

    def handle(self, sock):
        ticket, channel_key = self.authenticate(sock)
        can_write = ticket["client_id"] in self.config["writers"]
        while True:
            request = open_json(channel_key, "rpc-request", receive(sock))
            if not isinstance(request, dict):
                raise ProtocolError("invalid RPC object")
            nonce = require_nonce(request.get("nonce"))
            request_id = require_nonce(request.get("request_id"))
            check_lifetime(ticket["issued_at"], ticket["expires_at"], int(self.store.clock()))
            error = rpc_error(request, can_write)
            if error:
                result = {"ok": False, "error": error}
            else:
                try:
                    result = self.store.execute(ticket, request)
                except sqlite3.Error:
                    result = {"ok": False, "error": "storage_unavailable"}
            send(sock, seal_json(channel_key, "rpc-response", {
                "nonce": nonce, "request_id": request_id, **result,
            }))
            if result["ok"]:
                print(f"[SERVER] HMAC verified and {request['op']} executed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=DEFAULT_DIR / "resource.json")
    parser.add_argument("--db", default=DEFAULT_DIR / "resource.sqlite3")
    parser.add_argument("--port", type=int, default=RESOURCE_PORT)
    args = parser.parse_args()
    try:
        config = load_config(args.config, "resource")
        with closing(ResourceStore(args.db)) as store:
            run_service(args.port, ResourceServer(config, store).handle, "SERVER")
    except (OSError, CryptoError, ProtocolError, sqlite3.Error) as error:
        parser.exit(1, f"Resource server: {error}\n")


if __name__ == "__main__":
    main()
