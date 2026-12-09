# Security

This gateway holds model-provider keys and carries source code to model vendors. Please report a weakness
privately: use **Report a vulnerability** on this repository's Security tab (GitHub private vulnerability reporting).
Do not open a public issue.

Out of scope: a local user who already holds the gateway's local token, and anything that needs root on the machine.

## Design limits worth knowing
- It listens on loopback only. It is not built for a network, a container port mapping or a reverse proxy in front.
- Keys are read from a helper command at use, held in memory and never written to disk or to logs. The held copy is
  zeroized when dropped. The copies made while a request is sent are not: in hyper's `HeaderValue`, hyper's write
  buffer and rustls' buffers (`docs/notes/GW1.md`).
- TLS is rustls with the bundled Mozilla roots (`webpki-roots`); the system trust store is not used.
