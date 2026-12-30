"""Authenticate clients and issue encrypted service tickets."""

import argparse
import secrets
import sqlite3
import threading
import time
from contextlib import closing

from config import DEFAULT_DIR, KDC_PORT, identity, load_config
from crypto_utils import KEY_SIZE, CryptoError, open_json, seal_json
from protocol import (
    KDC_FRESHNESS, REPLAY_LIMIT, TICKET_LIFETIME, ProtocolError, fields, receive,
    require_nonce, run_service, send,
)


class KDCReplayStore:
    """Persist authenticated KDC request nonces until their freshness window ends."""

    def __init__(self, path, clock=time.time):
        self.db = sqlite3.connect(path, timeout=2, check_same_thread=False)
        self.clock = clock
        self.lock = threading.Lock()
        try:
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS kdc_replay (
                    client_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    PRIMARY KEY (client_id, nonce)
                );
                CREATE INDEX IF NOT EXISTS kdc_replay_expiry ON kdc_replay (expires_at);
            """)
        except sqlite3.Error:
            self.db.close()
            raise

    def close(self):
        self.db.close()

    def reserve(self, client_id, nonce, sent_at):
        try:
            with self.lock, self.db:
                self.db.execute("BEGIN IMMEDIATE")
                now = int(self.clock())
                if type(sent_at) is not int or not sent_at <= now < sent_at + KDC_FRESHNESS:
                    raise ProtocolError("stale key request")
                self.db.execute("DELETE FROM kdc_replay WHERE expires_at <= ?", (now,))
                count = self.db.execute("SELECT COUNT(*) FROM kdc_replay").fetchone()[0]
                if count < REPLAY_LIMIT:
                    inserted = self.db.execute(
                        "INSERT INTO kdc_replay (client_id, nonce, expires_at) VALUES (?, ?, ?) "
                        "ON CONFLICT (client_id, nonce) DO NOTHING",
                        (client_id, nonce, sent_at + KDC_FRESHNESS),
                    )
                    if inserted.rowcount == 1:
                        return now
        except sqlite3.Error as error:
            raise ProtocolError("KDC replay storage unavailable") from error
        raise ProtocolError("replayed key request or KDC cache full")


class KDC:
    def __init__(self, config, replay_store):
        self.config = config
        self.replay_store = replay_store

    def issue(self, message):
        fields(message, "client_id", "box")
        client_id = identity(message["client_id"])
        client_key = self.config["client_keys"].get(client_id)
        if client_key is None:
            raise ProtocolError("unknown client")
        request = open_json(client_key, ["kdc-request", client_id], message["box"])
        fields(request, "server_id", "nonce", "sent_at")
        nonce = require_nonce(request["nonce"])
        server_id = self.config["server_id"]
        if request["server_id"] != server_id:
            raise ProtocolError("unknown resource server")
        now = self.replay_store.reserve(client_id, nonce, request["sent_at"])

        claims = {
            "client_id": client_id,
            "server_id": server_id,
            "session_key": secrets.token_hex(KEY_SIZE),
            "issued_at": now,
            "expires_at": now + TICKET_LIFETIME,
        }
        ticket = seal_json(self.config["server_key"], ["ticket", server_id], claims)
        return seal_json(
            client_key, ["kdc-reply", client_id], {**claims, "nonce": nonce, "ticket": ticket}
        )

    def handle(self, sock):
        reply = self.issue(receive(sock))
        send(sock, reply)
        print("[KDC] Client authenticated and encrypted ticket issued", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=DEFAULT_DIR / "kdc.json")
    parser.add_argument("--db", default=DEFAULT_DIR / "kdc.sqlite3", help="KDC replay database path")
    parser.add_argument("--port", type=int, default=KDC_PORT)
    args = parser.parse_args()
    try:
        config = load_config(args.config, "kdc")
        with closing(KDCReplayStore(args.db)) as replay_store:
            run_service(args.port, KDC(config, replay_store).handle, "KDC")
    except (OSError, CryptoError, ProtocolError, sqlite3.Error) as error:
        parser.exit(1, f"KDC: {error}\n")


if __name__ == "__main__":
    main()
