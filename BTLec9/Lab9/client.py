"""Obtain a KDC ticket and call the resource service over an authenticated channel."""

import argparse
import json
import time
from contextlib import contextmanager

from config import DEFAULT_DIR, KDC_PORT, RESOURCE_PORT, load_config
from crypto_utils import (
    CryptoError, decode_key, derive_channel_key, open_json, random_nonce, seal_json,
)
from protocol import (
    TIMEOUT, ProtocolError, check_lifetime, connect, fields, receive, require_nonce, send,
)


def request_session(config, port, timeout=TIMEOUT, announce=None):
    client_id = config["client_id"]
    server_id = config["server_id"]
    key = config["client_key"]
    nonce = random_nonce()
    message = {
        "client_id": client_id,
        "box": seal_json(key, ["kdc-request", client_id], {
            "server_id": server_id, "nonce": nonce, "sent_at": int(time.time()),
        }),
    }
    if announce:
        announce(f"Requesting a session ticket for {server_id}")
    try:
        with connect(port, timeout) as sock:
            send(sock, message)
            reply = open_json(key, ["kdc-reply", client_id], receive(sock))
    except EOFError as error:
        raise ProtocolError("KDC closed the connection before replying") from error
    fields(reply, "client_id", "server_id", "nonce", "session_key", "issued_at", "expires_at", "ticket")
    if (reply["client_id"], reply["server_id"], reply["nonce"]) != (client_id, server_id, nonce):
        raise ProtocolError("KDC reply does not match this request")
    check_lifetime(reply["issued_at"], reply["expires_at"], int(time.time()))
    reply["session_key"] = decode_key(reply["session_key"])
    return reply


class Channel:
    def __init__(self, sock, key):
        self.sock = sock
        self.key = key

    def call(self, op, key, **params):
        request = {
            "op": op, "key": key, **params,
            "nonce": random_nonce(), "request_id": random_nonce(),
        }
        try:
            send(self.sock, seal_json(self.key, "rpc-request", request))
            reply = open_json(self.key, "rpc-response", receive(self.sock))
        except EOFError as error:
            raise ProtocolError("resource server closed the connection before replying") from error
        if not isinstance(reply, dict) or type(reply.get("ok")) is not bool:
            raise ProtocolError("invalid RPC result")
        result_field = "value" if reply["ok"] else "error"
        fields(reply, "nonce", "request_id", "ok", result_field)
        if reply["nonce"] != request["nonce"] or reply["request_id"] != request["request_id"]:
            raise ProtocolError("RPC reply does not match this request")
        return {"ok": reply["ok"], result_field: reply[result_field]}


@contextmanager
def open_channel(ticket, port, timeout=TIMEOUT, announce=None):
    session_key = ticket["session_key"]
    client_nonce = random_nonce()
    hello = {
        "ticket": ticket["ticket"],
        "box": seal_json(session_key, "resource-hello", {"client_nonce": client_nonce}),
    }
    with connect(port, timeout) as sock:
        if announce:
            announce("KDC reply verified and encrypted ticket forwarded")
        try:
            send(sock, hello)
            challenge = open_json(session_key, ["resource-challenge", client_nonce], receive(sock))
            fields(challenge, "server_nonce")
            server_nonce = require_nonce(challenge["server_nonce"])
            channel_key = derive_channel_key(session_key, client_nonce, server_nonce)
            send(sock, seal_json(channel_key, "resource-proof", {"server_nonce": server_nonce}))
            ready = open_json(channel_key, "resource-ready", receive(sock))
        except EOFError as error:
            raise ProtocolError("resource server closed the handshake early") from error
        fields(ready, "ready")
        if ready["ready"] is not True:
            raise ProtocolError("resource server did not confirm authentication")
        if announce:
            announce(f"Secure channel established with {ticket['server_id']}")
        yield Channel(sock, channel_key)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=DEFAULT_DIR / "alice.json")
    parser.add_argument("--kdc-port", type=int, default=KDC_PORT)
    parser.add_argument("--resource-port", type=int, default=RESOURCE_PORT)
    commands = parser.add_subparsers(dest="op", required=True)
    commands.add_parser("read").add_argument("key")
    write = commands.add_parser("write")
    write.add_argument("key")
    write.add_argument("value")
    write.add_argument("--integer", action="store_true", help="store the value as a JSON integer")
    args = parser.parse_args()

    def announce(message):
        print(f"[CLIENT] {message}", flush=True)

    try:
        params = {}
        if args.op == "write":
            params["value"] = int(args.value) if args.integer else args.value
        config = load_config(args.config, "client")
        ticket = request_session(config, args.kdc_port, announce=announce)
        with open_channel(ticket, args.resource_port, announce=announce) as channel:
            announce(f"Sending authenticated {args.op} RPC")
            result = channel.call(args.op, args.key, **params)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Client: {error}\n")
    print("[CLIENT]", json.dumps(result, ensure_ascii=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
