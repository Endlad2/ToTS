#!/usr/bin/env bash
# Run only on an authorized disposable test VPS. Requires Docker and an existing TUN device.
# Example: sudo ./benchmark-docker.sh ./tots-server ./tots-client
set -euo pipefail
umask 077
die() { printf 'ToTS benchmark failed: %s\n' "$*" >&2; exit 1; }
[[ $# == 2 ]] || die 'usage: benchmark-docker.sh path/to/tots-server path/to/tots-client'
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
server_bin=$(realpath -- "$1")
client_bin=$(realpath -- "$2")
[[ -x "$server_bin" && -x "$client_bin" ]] || die 'server and client binaries must exist and be executable'
[[ -c /dev/net/tun ]] || die 'the host must already expose /dev/net/tun'
command -v docker >/dev/null && docker info >/dev/null 2>&1 || die 'Docker daemon is unavailable'
for f in benchmark-Dockerfile benchmark-fixture.py benchmark-load.py; do
  [[ -f "$here/$f" ]] || die "missing $f"
done

stage=$(mktemp -d)
suffix=${stage##*.}
prefix="tots-mine-${suffix,,}"
client="$prefix-client"
relay="$prefix-relay"
server="$prefix-server"
clientnet="$prefix-clientnet"
peernet="$prefix-peernet"
image="$prefix:run"
cleanup() {
  docker rm -f "$client" "$relay" "$server" >/dev/null 2>&1 || true
  docker network rm "$clientnet" "$peernet" >/dev/null 2>&1 || true
  docker image rm "$image" >/dev/null 2>&1 || true
  rm -rf -- "$stage"
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

mkdir -- "$stage"/{build,relay,server,client}
cp -- "$here/benchmark-Dockerfile" "$stage/build/Dockerfile"
# Secrets are never in the Docker build context, image, service arguments, or normal output.
docker build --quiet --tag "$image" "$stage/build" >/dev/null
docker network create --internal "$clientnet" >/dev/null
docker network create --internal "$peernet" >/dev/null

opts=(--init --cap-drop ALL --security-opt no-new-privileges --log-driver none)
tunopts=(--cap-add NET_ADMIN --device /dev/net/tun)
docker run -d --name "$server" --network "$peernet" "${opts[@]}" "${tunopts[@]}" \
  --mount "type=bind,source=$server_bin,target=/work/tots-server,readonly" \
  --mount "type=bind,source=$stage/server,target=/state" \
  --mount "type=bind,source=$here/benchmark-fixture.py,target=/work/fixture.py,readonly" \
  "$image" sleep infinity >/dev/null
docker run -d --name "$relay" --network "$clientnet" "${opts[@]}" \
  --sysctl net.ipv4.ip_forward=0 --mount "type=bind,source=$stage/relay,target=/state" \
  "$image" sleep infinity >/dev/null
docker network connect "$peernet" "$relay"

# Explicitly select each network attachment rather than relying on eth0 order.
address() {
  docker inspect --format "{{(index .NetworkSettings.Networks \"$2\").IPAddress}}" "$1"
}
server_ip=$(address "$server" "$peernet")
relay_peer_ip=$(address "$relay" "$peernet")
relay_client_ip=$(address "$relay" "$clientnet")

docker exec -i "$relay" python3 - "$server_ip" "$relay_peer_ip" "$relay_client_ip" >"$stage/request.json" <<'PY'
import ipaddress
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import uuid

os.umask(0o077)
peer, relay, listen = (str(ipaddress.IPv4Address(x)) for x in sys.argv[1:])
ca = Path("/state/ca.pem")
def openssl(*cmd):
    subprocess.run(["openssl", *cmd], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=mine-turns-bench-root", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", "/state/ca-key.pem", "-out", str(ca))
openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=mine-turns-bench",
        "-keyout", "/state/key.pem", "-out", "/state/leaf.csr")
ext = Path("/state/leaf.ext")
ext.write_text("basicConstraints=critical,CA:FALSE\n"
               "keyUsage=critical,digitalSignature,keyEncipherment\n"
               "extendedKeyUsage=serverAuth\n"
               f"subjectAltName=IP:{listen}\n")
openssl("x509", "-req", "-in", "/state/leaf.csr", "-days", "1", "-sha256",
        "-CA", str(ca), "-CAkey", "/state/ca-key.pem", "-CAcreateserial",
        "-extfile", str(ext), "-out", "/state/cert.pem")
Path("/state/ca-key.pem").unlink()
accounts = [
    dict(username="tots_" + secrets.token_hex(12), password=secrets.token_urlsafe(32),
         url=f"turns:{listen}:5349?transport=udp")
    for _ in range(2)
]
opts = [
    f"listening-ip={listen}", f"relay-ip={relay}", "listening-port=5349", "tls-listening-port=5349",
    "no-tcp", "no-tls", "no-tcp-relay", "no-tlsv1", "no-tlsv1_1",
    "no-stun", "no-cli", "no-multicast-peers", "no-dynamic-ip-list",
    "realm=mine-turns-bench", "lt-cred-mech", "fingerprint", "stale-nonce=600",
    "user-quota=27", "total-quota=54", "min-port=50000", "max-port=50127",
    "relay-threads=2", f"allowed-peer-ip={peer}",
    "denied-peer-ip=0.0.0.0-255.255.255.255",
    "denied-peer-ip=::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
    "cert=/state/cert.pem", "pkey=/state/key.pem",
    "userdb=/state/turndb", "pidfile=/state/turn.pid", "log-file=stdout",
]
opts.extend(f"user={account['username']}:{account['password']}" for account in accounts)
Path("/state/turnserver.conf").write_text("\n".join(opts) + "\n")
print(json.dumps({
    "provider": "mine-turns",
    "provider_data": {"mine-turns": {"credentials": accounts, "ca_pem": ca.read_text()}},
    "password": secrets.token_hex(30), "device_id": str(uuid.uuid4()), "valid_days": 1,
}))
PY

# Enforce TLS authentication in the client. The DTLS listener is accessible
# only from this run's private client network and uses unique throwaway credentials.
start_dataplane() {
  docker exec -d "$relay" /bin/sh -eu -c 'umask 077; exec turnserver -c /state/turnserver.conf >/state/relay.log 2>&1'
  docker exec -d "$server" /bin/sh -eu -c '
    umask 077
    echo "$$" >/state/server.pid
    export TOTS_ADMIN_TOKEN=$(cat /state/admin)
    exec /work/tots-server --public-host "$1" --db /state/test.db \
      --api-listen 127.0.0.1:9080 --webrtc-listen 127.0.0.1:7800 \
      --turn-listen "$1:7801" --tun-name totsbench0 >/state/server.log 2>&1
  ' _ "$server_ip"
  local i
  for ((i=0;i<30;i++)); do
    if docker exec "$server" /bin/sh -ec 'ip -4 addr show dev totsbench0 | grep -q "10.77.0.1/16"; curl --fail --silent --max-time 2 http://127.0.0.1:9080/health >/dev/null' 2>/dev/null \
      && docker exec "$relay" /bin/sh -ec 'ss -lun | grep -q ":5349 "' && \
      docker exec "$relay" /bin/sh -ec 'test -s /state/turn.pid && kill -0 "$(cat /state/turn.pid)"'; then
      docker exec -d "$server" /bin/sh -eu -c 'umask 077; echo "$$" >/state/fixture.pid; exec python3 /work/fixture.py'
      return 0
    fi
    sleep 1
  done
  die 'isolated server/API, DTLS listener, or server TUN did not become ready'
}
stop_dataplane() {
  local container=$1 pidfile=$2
  docker exec "$container" /bin/sh -eu -c '
    pid=$(cat "$1")
    case "$pid" in ""|*[!0-9]*|0|1) exit 1 ;; esac
    kill -TERM "$pid"
    for i in $(seq 1 50); do
      if ! kill -0 "$pid" 2>/dev/null; then exit 0; fi
      sleep 0.1
    done
    exit 1
  ' _ "$pidfile"
}
docker exec "$server" /bin/sh -eu -c 'umask 077; openssl rand -hex 32 >/state/admin'
start_dataplane

# Provision via the real loopback management API, exposing no bearer in argv or output.
docker exec -i "$server" python3 -c '
import json, sys, urllib.error, urllib.request
from pathlib import Path
req = urllib.request.Request(
    "http://127.0.0.1:9080/v1/configs", data=sys.stdin.buffer.read(), method="POST",
    headers={"Content-Type": "application/json",
             "Authorization": "Bearer " + Path("/state/admin").read_text().strip()})
try:
    with urllib.request.urlopen(req, timeout=30) as resp:
        uri = json.load(resp)["uri"]
    if not isinstance(uri, str) or not uri.startswith("tots://"):
        raise ValueError()
except urllib.error.HTTPError as error:
    raise SystemExit(f"could not provision benchmark config: HTTP {error.code}")
except (OSError, KeyError, ValueError):
    raise SystemExit("could not provision benchmark config")
print(uri)
' <"$stage/request.json" >"$stage/client/config.uri"
rm -f -- "$stage/request.json"

printf 'Equal-load runs: 50 parallel TCP streams x 1 MiB per run; own TURN/DTLS only.\n'
for workers in 1 10 27 50; do
  rm -f -- "$stage/client/status.json"
  docker run -d --name "$client" --network "$clientnet" "${opts[@]}" "${tunopts[@]}" --cap-add NET_RAW \
    --mount "type=bind,source=$client_bin,target=/work/tots-client,readonly" \
    --mount "type=bind,source=$stage/client,target=/state" \
    --mount "type=bind,source=$here/benchmark-load.py,target=/work/load.py,readonly" \
    "$image" /bin/sh -eu -c 'umask 077; exec /work/tots-client --config-file /state/config.uri \
      --status-file /state/status.json --relay-only --no-egress-pinning --tun-name totsbench0 --n "$1" >/state/client.log 2>&1' _ "$workers" >/dev/null

  read_status() {
    docker exec "$client" python3 -c 'import json; s=json.load(open("/state/status.json")); print(s["workersHealthy"], s["workersTarget"], s["connected"])' 2>/dev/null
  }
  printf 'Waiting for %s healthy workers.\n' "$workers"
  ready=false
  status='0 0 False'
  for ((i=0;i<240;i++)); do
    status=$(read_status) || status='0 0 False'
    if [[ "$status" == "$workers $workers True" ]]; then
      ready=true
      break
    fi
    [[ "$(docker inspect --format '{{.State.Running}}' "$client")" == true ]] || die "client exited before readiness ($workers workers)"
    sleep 1
  done
  "$ready" || die "worker pool not ready (healthy/target/connected: $status)"

  docker exec "$client" /bin/sh -ec 'ip -4 route get 10.77.0.1 | grep -Eq "dev totsbench0( |$)"' \
    || die 'fixture target does not route through the client TUN'
  read_rx() {
    docker exec "$client" python3 -c 'import json; print(json.load(open("/state/status.json"))["rxBytes"])' 2>/dev/null
  }
  before=$(read_rx) || die 'cannot read TUN traffic counters'
  [[ "$before" =~ ^[0-9]+$ ]] || die 'invalid TUN traffic counter'
  measurement=$(docker exec "$client" python3 /work/load.py "$workers")
  verified=false
  for ((i=0;i<8;i++)); do
    after=$(read_rx) || die 'cannot read TUN traffic counters'
    [[ "$after" =~ ^[0-9]+$ ]] || die 'invalid TUN traffic counter'
    if (( after - before >= 50 * 1024 * 1024 )); then verified=true; break; fi
    sleep 1
  done
  "$verified" || die 'client TUN counters do not account for the complete payload'
  status=$(read_status) || die 'client status disappeared after test'
  [[ "$status" == "$workers $workers True" ]] || die "worker pool degraded (healthy/target/connected: $status)"

  printf '%s\n' "$measurement"

  # Release this client, then discard relay and dataplane sessions between runs.
  docker stop -t 25 "$client" >/dev/null
  docker rm "$client" >/dev/null
  if [[ "$workers" != 50 ]]; then
    stop_dataplane "$relay" /state/turn.pid || die 'isolated relay did not stop between runs'
    stop_dataplane "$server" /state/fixture.pid || die 'isolated fixture did not stop between runs'
    stop_dataplane "$server" /state/server.pid || die 'isolated server did not stop between runs'
    start_dataplane
  fi
done
