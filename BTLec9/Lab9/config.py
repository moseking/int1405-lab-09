"""Generate separate per-process configuration files for the loopback demo."""

import argparse
import re
import secrets
from pathlib import Path

from crypto_utils import KEY_SIZE, decode_key, json_bytes, parse_json
from protocol import ProtocolError, fields

DEFAULT_DIR = Path(".lab9")
KDC_PORT = 9091
RESOURCE_PORT = 9092
RESOURCE_ID = "Server_Bob"


def identity(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}", value):
        raise ProtocolError("invalid identity")
    return value


def load_config(path, role):
    data = parse_json(Path(path).read_bytes())
    if role == "kdc":
        fields(data, "server_id", "server_key", "client_keys")
        if not isinstance(data["client_keys"], dict) or not data["client_keys"]:
            raise ProtocolError("invalid client keys")
        data["client_keys"] = {
            identity(name): decode_key(key) for name, key in data["client_keys"].items()
        }
    elif role == "resource":
        fields(data, "server_id", "server_key", "writers")
        if not isinstance(data["writers"], list):
            raise ProtocolError("invalid writers list")
        data["writers"] = frozenset(identity(name) for name in data["writers"])
    elif role == "client":
        fields(data, "server_id", "client_id", "client_key")
        identity(data["client_id"])
        data["client_key"] = decode_key(data["client_key"])
    else:
        raise ValueError("unknown configuration role")
    identity(data["server_id"])
    if "server_key" in data:
        data["server_key"] = decode_key(data["server_key"])
    return data


def init_demo(directory):
    directory = Path(directory)
    # A newly created directory prevents accidentally replacing an existing realm.
    directory.mkdir(parents=True, exist_ok=False)
    server_key = secrets.token_hex(KEY_SIZE)
    client_keys = {name: secrets.token_hex(KEY_SIZE) for name in ("alice", "reader")}
    files = {
        "kdc.json": {
            "server_id": RESOURCE_ID, "server_key": server_key, "client_keys": client_keys,
        },
        "resource.json": {
            "server_id": RESOURCE_ID, "server_key": server_key, "writers": ["alice"],
        },
    }
    for name, key in client_keys.items():
        files[f"{name}.json"] = {
            "server_id": RESOURCE_ID, "client_id": name, "client_key": key,
        }
    for filename, value in files.items():
        with (directory / filename).open("xb") as config_file:
            config_file.write(json_bytes(value) + b"\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("init",))
    parser.add_argument("--dir", type=Path, default=DEFAULT_DIR)
    args = parser.parse_args()
    try:
        init_demo(args.dir)
    except OSError as error:
        parser.exit(1, f"Could not initialize demo: {error}\n")
    print(f"Generated per-process configuration files in {args.dir}.")


if __name__ == "__main__":
    main()
