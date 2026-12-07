import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from configure import credential_file, dtls_nft, private_write, render


class ConfigTest(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(
            listen_ip="10.0.0.2", external_ip="8.8.4.4", peer_ip="10.0.0.3",
            realm="turn.example.test", cert="/test/cert.pem", key="/test/key.pem",
            userdb="/test/users", pidfile="/test/pid", dtls_port=5349,
            min_relay_port=50000, max_relay_port=50127,
        )
        self.users = [
            {"username": "test1", "password": "x" * 36},
            {"username": "test2", "password": "y" * 36},
        ]

    def test_explicit_security_constraints(self):
        lines = render(self.args, self.users).splitlines()
        for value in [
            "listening-port=5349", "tls-listening-port=5349", "no-tcp", "no-tls", "no-tcp-relay", "lt-cred-mech",
            "no-stun", "no-cli", "allowed-peer-ip=10.0.0.3",
            "denied-peer-ip=0.0.0.0-255.255.255.255",
            "denied-peer-ip=::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "external-ip=8.8.4.4/10.0.0.2", "user-quota=27", "total-quota=54",
        ]:
            self.assertIn(value, lines)
        self.assertNotIn("no-dtls", lines)
        self.assertNotIn("no-auth", lines)

    def test_dtls_filter_bound_to_listener_only(self):
        nft = dtls_nft(self.args)
        self.assertIn("ip daddr 10.0.0.2 udp dport 5349 jump dtls_record", nft)
        self.assertIn("@th,64,8 { 20, 21, 22, 23 } @th,72,16 { 0xfeff, 0xfefd }", nft)
        self.assertIn("@th,96,32 != 0x2112a442 return", nft)
        self.assertIn("dtls_record counter drop", nft)
        self.assertNotIn("flush ruleset", nft)

    def test_duplicate_account_rejected(self):
        with self.assertRaisesRegex(ValueError, "unique"):
            render(self.args, [self.users[0]] * 2)

    def test_smaller_port_range_rejected(self):
        self.args.max_relay_port = self.args.min_relay_port + 50
        with self.assertRaisesRegex(ValueError, "27 ports"):
            render(self.args, self.users)

    def test_unsafe_peer_or_option_injection_rejected(self):
        for peer in ("127.0.0.1", "169.254.169.254", "0.0.0.0", "224.1.1.1", "::1"):
            with self.subTest(peer=peer), self.assertRaises(ValueError):
                self.args.peer_ip = peer
                render(self.args, self.users)
        self.args.peer_ip = "10.0.0.3"
        self.users[0]["username"] = "ua\nno-auth"
        with self.assertRaisesRegex(ValueError, "username"):
            render(self.args, self.users)

    def test_private_explicit_create(self):
        with TemporaryDirectory() as d:
            target = Path(d) / "accounts.json"
            private_write(target, "[]")
            self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)
            self.assertEqual(credential_file(target), [])
            with self.assertRaises(FileExistsError):
                private_write(target, "replaced")
            self.assertEqual(target.read_text(), "[]")
            target.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "private regular file"):
                credential_file(target)


if __name__ == "__main__":
    unittest.main()
