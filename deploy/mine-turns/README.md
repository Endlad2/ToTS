# ToTS private TURN over DTLS

This is a dedicated coturn instance for relaying ToTS datagrams to **one** authorized ToTS
server IP, not a general-purpose TURN service. It uses DTLS/UDP between clients and coturn;
the coturn-to-ToTS hop uses UDP and still carries the encrypted ToTS protocol. No call
provider is involved.

- Client endpoint: `turns:<certificate-name>:5349?transport=udp`. For an IP URI the
  certificate must contain that IP in its SAN; for a hostname it must contain a matching
  DNS SAN. Configure the client with the issuing CA's public PEM, not the server key.
- Each worker gets its own allocation. One username/password allows **27 simultaneous
  allocations** on this instance; two separate credentials can support 50 workers.
  A credential reused by multiple clients shares that same server-side quota.
- Only UDP 5349 and the configured UDP relay range are required. No unauthenticated
  allocation. The systemd unit uses a dedicated nftables DTLS-header guard, because
  coturn demultiplexes plain UDP and DTLS on the shared port. On some builds
  `no-udp` also disables the DTLS listener, so the firewall guard is required.
  No standalone STUN Binding service, TCP relay,
  or coturn management CLI. A TURN permission can target only the specified peer IP.
  Coturn filters by peer **address**, not peer port; enforce the ToTS peer port at the
  firewall as well when the host and network topology permit.
- Start with a current distro-supported coturn package. Use a valid dedicated leaf certificate
  and protect the private key exactly as a credential. The port range must not overlap any
  existing listeners; NAT, if present, must map each relay UDP port to the same external port.

## Stage and install on Debian

Use an existing authenticated shell; do not put credentials in the repository, shell history,
or GitHub Actions logs. Inspect any existing TURN service/port assignments before installing.
Examples below assume the `coturn` and `nftables` packages are installed and apt has already created the
`turnserver` service account;
do not overwrite the packaged coturn configuration or restart another active relay.

1. In a private staging directory, generate two random credentials; preserve the JSON
   securely for provisioning ToTS and for future rotations. Set `LISTEN_IP` to an address
   actually configured on the host, `TOTS_PEER_IP` to the exact authorized peer address
   that coturn will send to, and `TURN_NAME` to the name used by clients.
   With simple one-to-one NAT, add `--external-ip PUBLIC_IP` to the render command.

   ```sh
   umask 077
   python3 configure.py generate --count 2 --out ./accounts.json
   python3 configure.py render --listen-ip "$LISTEN_IP" --peer-ip "$TOTS_PEER_IP" \
      --realm "$TURN_NAME" --credentials ./accounts.json --out ./turnserver.conf \
      --nft-out ./dtls-only.nft
   ```

2. Check both file paths and that `5349/udp` and `50000..50127/udp` are free.
   Back up any pre-existing **dedicated** configuration and unit first; then install
   using root, putting certificate full chain and key in `/etc/tots-coturn/`.

   ```sh
   install -d -o root -g turnserver -m 0750 /etc/tots-coturn
   install -o root -g turnserver -m 0640 ./turnserver.conf /etc/tots-coturn/turnserver.conf
   install -o root -g root -m 0644 ./dtls-only.nft /etc/tots-coturn/dtls-only.nft
   nft --check -f /etc/tots-coturn/dtls-only.nft
   install -o root -g turnserver -m 0640 ./fullchain.pem /etc/tots-coturn/fullchain.pem
   install -o root -g turnserver -m 0640 ./key.pem /etc/tots-coturn/key.pem
   install -m 0644 ./tots-coturn.service /etc/systemd/system/tots-coturn.service
   systemctl daemon-reload
   systemctl enable --now tots-coturn.service
   systemctl --no-pager status tots-coturn.service
   ss -lun
   ```

3. Open only these ports on your existing firewall/cloud rules. Where practical, restrict relay
   port ingress to the known ToTS peer, and egress to that peer's ToTS UDP port
   (default 7801), without blocking coturn’s connection replies. If coturn and ToTS
   share an IPv4 address, use that real host address rather than loopback in the relay
   config; local routing must make the chosen peer reachable. Keep access to existing
   SSH/service ports unchanged. The `inet tots_dtls` guard affects only the configured
   IPv4 listener/UDP port; install both the guard and coturn config from the same
   rendering run. If a separate firewall manager flushes the complete nftables
   ruleset, include the guard in that manager's reload configuration or the
   DTLS-only property will be lost on the next flush. Check with
   `nft list table inet tots_dtls`. After stopping this dedicated instance, delete
   only its guard with `nft delete table inet tots_dtls` if rolling it back.

## Verify the relay independently of the VPN

First verify the secure handshake, using the name or IP exactly as configured in the client:

```sh
openssl s_client -dtls1_2 -connect "$TURN_NAME:5349" -servername "$TURN_NAME" \
  -verify_hostname "$TURN_NAME" -verify_return_error -CAfile ./ca.pem -brief </dev/null
```

For an IP SAN, omit `-servername` and replace `-verify_hostname` with `-verify_ip`.
Require a successful certificate verification; don't accept an unverified connection.

For the transport data probe, run `turnutils_peer -L "$TOTS_PEER_IP" -p 17880` temporarily
on the authorized ToTS peer, not public Internet targets. Use a disposable test identity on a
trusted test host: coturn's test utility takes its password as an argument and local process
listing may expose it while the command runs.

```sh
timeout 35s turnutils_uclient -S -E ./ca.pem -c -m 2 -n 10 -p 5349 \
  -e "$TOTS_PEER_IP" -r 17880 -u "$TEST_TURN_USER" -w "$TEST_TURN_PASSWORD" "$TURN_NAME"
```

Check that UDP echo messages return. For the quota boundary, use coturn log output on an
isolated instance (temporarily add `verbose`) and verify that the 28th concurrent allocation
for a single username gets error 486, while exactly 27 are admitted. Some versions of
`turnutils_uclient` round odd client counts up; do not rely on an odd `-m` as proof of the
number of allocations. Test an untrusted CA, invalid credentials, a peer outside the allowlist,
and plaintext attempts against the **same test server**; they must never produce a working
relay. This relay test is not a substitute for an end-to-end ToTS tunnel test: use the actual
client in relay-only mode and compare equal-payload runs with 1, 27 and 50 workers (two
credentials needed for 50). Throughput depends on relay and network capacity; it does not
necessarily scale linearly.

Renderer regression tests: `cd deploy/mine-turns && python3 -B -m unittest -v`.

## Docker/TUN throughput sweep

On the disposable VPS with Docker and `/dev/net/tun`, build both binaries
from this same revision, then run:

```sh
cargo build --locked --release -p tots-server -p tots-client
sudo ./deploy/mine-turns/benchmark-docker.sh ./target/release/tots-server ./target/release/tots-client
```

The benchmark uses two internal Docker networks, a fresh TURN instance with
two credentials, and a private ToTS config issued through the actual management
API. For each of 1, 10, 27 and 50 workers it times the same 50 parallel TCP
downloads of 1 MiB each. The fixture exists only on the server TUN IP, curl is
bound to the client TUN, and the script fails instead of reporting a speed if
a transfer or worker is missing. This measures **same-host container download
throughput**, not the Internet speed of clients connecting to that VPS.
The system coturn and the existing ToTS service are not used or restarted.
