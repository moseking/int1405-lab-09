"""Exercise the real Lab 9 daemons with temporary credentials and two SQLite stores."""
import os
import hashlib
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from client import open_channel, request_session
from config import init_demo, load_config
from crypto_utils import json_bytes, open_json, random_nonce, seal_json
from protocol import ProtocolError, connect, receive, send

LAB = Path(__file__).resolve().parent


@contextmanager
def daemon(directory, name):
    log = directory / (name + ".log")
    with log.open("wb") as dest:
        process = subprocess.Popen(
            [sys.executable, "-B", str(LAB / (name + ".py")), "--port", "0"],
            cwd=directory, stdin=subprocess.DEVNULL, stdout=dest, stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                first = log.read_text(encoding="utf-8").partition("\n")
                if first[1] and "listening on 127.0.0.1:" in first[0]:
                    print(first[0], "PID", process.pid)
                    yield int(first[0].rsplit(":", 1)[1])
                    return
                if process.poll() is not None:
                    break
                time.sleep(0.03)
            raise RuntimeError(log.read_text(encoding="utf-8") or "Startup timeout")
        finally:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=5)
            for line in log.read_text(encoding="utf-8").splitlines()[1:]:
                print(line)


def check(label, actual, expected):
    print(label, "->", actual)
    if actual != expected:
        raise RuntimeError(f"{label} expected {expected!r}")


def main():
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        config = directory / ".lab9"
        init_demo(config)
        alice, reader = (load_config(config / (name + ".json"), "client")
                         for name in ("alice", "reader"))
        print("[CLIENT] PID", os.getpid())
        with daemon(directory, "kdc_server") as kdc, daemon(directory, "resource_server") as server:
            grant = request_session(alice, kdc, announce=print)
            check("[KDC] Ticket lifetime (s)", grant["expires_at"] - grant["issued_at"], 300)
            with open_channel(grant, server, announce=print) as channel:
                request = {"op": "write", "key": "Balance", "value": 500,
                           "nonce": random_nonce(), "request_id": random_nonce()}
                packet = seal_json(channel.key, "rpc-request", request)
                for label, expected in (("alice WRITE Balance", {"ok": True, "value": 500}),
                                        ("Repeat identical encrypted RPC", {"ok": False, "error": "replay"})):
                    # Correlate the two sends without recording keys or the replayable packet.
                    packet_id = hashlib.sha256(json_bytes(packet)).hexdigest()[:16]
                    print(f"[CLIENT] AES-CBC + HMAC-SHA256 | envelope={packet_id} "
                          f"| fields={sorted(packet)} | ciphertext_base64_chars={len(packet['ciphertext'])}")
                    send(channel.sock, packet)
                    reply = open_json(channel.key, "rpc-response", receive(channel.sock))
                    check(label, reply, {**expected, "nonce": request["nonce"],
                                         "request_id": request["request_id"]})
            with open_channel(request_session(reader, kdc), server) as channel:
                check("reader READ", channel.call("read", "Balance"), {"ok": True, "value": 500})
                check("reader WRITE 900", channel.call("write", "Balance", value=900),
                      {"ok": False, "error": "forbidden"})
            with open_channel(grant, server) as channel:
                check("alice READ after denial", channel.call("read", "Balance"), {"ok": True, "value": 500})
            nonce = random_nonce()
            auth = {"client_id": "alice", "box": seal_json(alice["client_key"], ["kdc-request", "alice"],
                    {"nonce": nonce, "sent_at": int(time.time()), "server_id": alice["server_id"]})}
            with connect(kdc) as sock:
                send(sock, auth)
                check("KDC echoed nonce", open_json(alice["client_key"], ["kdc-reply", "alice"],
                                                     receive(sock))["nonce"], nonce)
            with connect(kdc) as sock:
                send(sock, auth)
                try:
                    receive(sock)
                except ProtocolError as exc:
                    check("Repeat KDC request", str(exc), "peer rejected the exchange")
                else:
                    raise RuntimeError("Duplicate KDC request accepted")


if __name__ == "__main__":
    main()
