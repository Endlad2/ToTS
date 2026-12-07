#!/usr/bin/env python3
"""Stage a private, DTLS-only coturn config for ToTS."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile

QUOTA = 27


def ipv4(text):
    ip = ipaddress.IPv4Address(text)
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_reserved:
        raise ValueError(f"{ip} must be a non-loopback, unicast IPv4 address")
    return ip


def token(text, pattern, label):
    if not isinstance(text, str) or re.fullmatch(pattern, text) is None:
        raise ValueError(f"invalid {label}")
    return text


def path_value(value):
    return token(str(value), r"/[a-zA-Z0-9_./-]+", "absolute path")


def private_write(target, content):
    # Exclusive publication also refuses existing symlinks. No secrets go to stdout.
    fd, temp = tempfile.mkstemp(prefix=".turn-stage-", dir=target.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        os.link(temp, target)
    finally:
        os.unlink(temp)


def credential_file(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), encoding="utf-8") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise ValueError("the credentials JSON must be a private regular file (chmod 600)")
        return json.load(source)


def render(args, accounts):
    listener = ipv4(args.listen_ip)
    external = ipv4(args.external_ip) if args.external_ip else None
    peer = ipv4(args.peer_ip)
    if external and not external.is_global:
        raise ValueError("external IP must be a public unicast address")
    realm = token(args.realm, r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", "realm")
    cert, key = path_value(args.cert), path_value(args.key)
    userdb, pidfile = path_value(args.userdb), path_value(args.pidfile)
    dtls, low, high = args.dtls_port, args.min_relay_port, args.max_relay_port
    if not (1024 <= dtls <= 65535 and 1024 <= low <= high <= 65535) or low <= dtls <= high:
        raise ValueError("DTLS and relay UDP ports must be separate, in 1024..65535")
    if not isinstance(accounts, list) or not 1 <= len(accounts) <= 64:
        raise ValueError("credentials must contain 1..64 accounts")
    if high - low + 1 < QUOTA * len(accounts):
        raise ValueError("relay port range must have at least 27 ports per account")
    lines = [
        f"listening-ip={listener}",
        f"relay-ip={listener}",
        f"listening-port={dtls}", f"tls-listening-port={dtls}",
        "no-tcp", "no-tls", "no-tcp-relay",
        "no-tlsv1", "no-tlsv1_1",
        f"min-port={low}", f"max-port={high}",
        f"cert={cert}", f"pkey={key}",
        f"realm={realm}", "lt-cred-mech",
        "fingerprint", "stale-nonce=600", "no-cli",
        "no-stun", "no-multicast-peers", "no-dynamic-ip-list", "no-dynamic-realms",
        "denied-peer-ip=0.0.0.0-255.255.255.255",
        "denied-peer-ip=::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        f"allowed-peer-ip={peer}",
        f"user-quota={QUOTA}", f"total-quota={QUOTA * len(accounts)}",
        f"userdb={userdb}", f"pidfile={pidfile}", "log-file=stdout", "simple-log",
    ]
    if external and external != listener:
        lines.append(f"external-ip={external}/{listener}")
    seen = set()
    for credentials in accounts:
        if not isinstance(credentials, dict) or set(credentials) != {"username", "password"}:
            raise ValueError("each account must have username and password fields only")
        user = token(credentials["username"], r"[a-zA-Z0-9_-]{1,64}", "username")
        password = token(credentials["password"], r"[A-Za-z0-9_-]{32,128}", "password (32..128 safe characters)")
        if user in seen:
            raise ValueError("each TURN username must be unique")
        seen.add(user)
        lines.append(f"user={user}:{password}")
    return "\n".join(lines) + "\n"

def dtls_nft(args):
    # coturn can demultiplex plain TURN on its TLS/DTLS port on the shared port.
    # Require a DTLS record header before coturn sees a packet. UDP payload byte
    # zero is at bit 64 of the UDP header; version follows the content type.
    # Initial DTLS 1.2 ClientHello records may carry the legacy FEFF version.
    bind = ipv4(args.listen_ip)
    port = args.dtls_port
    if not 1024 <= port <= 65535:
        raise ValueError("invalid DTLS port")
    return f"""add table inet tots_dtls
add chain inet tots_dtls input {{ type filter hook input priority -5; policy accept; }}
add chain inet tots_dtls dtls_record
flush chain inet tots_dtls input
flush chain inet tots_dtls dtls_record
add rule inet tots_dtls input ip daddr {bind} udp dport {port} jump dtls_record
add rule inet tots_dtls dtls_record udp length >= 21 @th,64,8 {{ 20, 21, 22, 23 }} @th,72,16 {{ 0xfeff, 0xfefd }} @th,96,32 != 0x2112a442 return
add rule inet tots_dtls dtls_record counter drop
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    gen = sub.add_parser("generate", help="create a private credentials JSON; do not overwrite")
    gen.add_argument("--count", type=int, default=2)
    gen.add_argument("--out", type=Path, required=True)
    cfg = sub.add_parser("render", help="stage a private config; do not overwrite")
    cfg.add_argument("--credentials", type=Path, required=True)
    cfg.add_argument("--out", type=Path, required=True)
    cfg.add_argument("--nft-out", type=Path, help="write the dedicated DTLS-only nftables guard")
    cfg.add_argument("--listen-ip", required=True)
    cfg.add_argument("--peer-ip", required=True, help="exact ToTS UDP peer IPv4 as seen by coturn")
    cfg.add_argument("--external-ip")
    cfg.add_argument("--realm", required=True)
    cfg.add_argument("--cert", default="/etc/tots-coturn/fullchain.pem")
    cfg.add_argument("--key", default="/etc/tots-coturn/key.pem")
    cfg.add_argument("--userdb", default="/var/lib/tots-coturn/turndb")
    cfg.add_argument("--pidfile", default="/run/tots-coturn/turnserver.pid")
    cfg.add_argument("--dtls-port", type=int, default=5349)
    cfg.add_argument("--min-relay-port", type=int, default=50000)
    cfg.add_argument("--max-relay-port", type=int, default=50127)
    args = parser.parse_args()
    try:
        if args.cmd == "generate":
            if not 1 <= args.count <= 64:
                raise ValueError("account count must be 1..64")
            accounts = [
                {"username": "tots_" + secrets.token_hex(12), "password": secrets.token_urlsafe(32)}
                for _ in range(args.count)
            ]
            result = json.dumps(accounts, indent=2) + "\n"
        else:
            result = render(args, credential_file(args.credentials))
            if args.nft_out:
                private_write(args.nft_out, dtls_nft(args))
        private_write(args.out, result)
    except (OSError, ValueError) as err:
        parser.exit(2, f"mine-turns: {err}\n")


if __name__ == "__main__":
    main()
