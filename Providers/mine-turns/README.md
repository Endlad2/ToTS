# mine-turns

Credential-only adapter for operator-hosted TURN servers. The caller implements
networking, DTLS, and worker scheduling separately.

```json
{
  "credentials": [
    {
      "url": "turns:turn.example.net:5349?transport=udp",
      "username": "replace-with-a-dedicated-user",
      "password": "replace-with-a-long-random-secret"
    }
  ]
}
```

Use one to ten distinct usernames. Only the canonical TURN-over-DTLS (UDP)
endpoint is returned; the port defaults to 5349. Publicly trusted certificates
do not need an additional setting. For a private CA, optionally provide the
public certificate bundle as the `ca_pem` JSON string; do not put a private key
there. Treat the whole ToTS client configuration like a password.
