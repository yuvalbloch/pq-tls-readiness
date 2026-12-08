8 Dec 2026 · run: https://github.com/yuvalbloch/pq-tls-readiness/actions/runs/48002034271 (artifact "confirm" has the .pcap files, kept 90 days) · script: `harness/confirm_first_offer.py`

**Question.** Three Chainguard images (OpenSSL 4.0.4) were shown as "◐ PQ on retry": their first ClientHello carries only an X25519 key share, and they send a post-quantum key share only after a HelloRetryRequest. Is that observation right, and does it make real connections classical?

**Answer.** The observation is right: Wireshark, reading tcpdump captures, sees exactly what our own parser and the TLS library report. It does not make connections classical with any of the 8 server images we test: each of them asks again, and the connection ends up X25519MLKEM768, at the cost of one extra round trip. A server that accepts the client's first offer would get classical.


## A. Wireshark (tshark) reading of the real traffic vs. our own parser

| Client | Role | First key share (Wireshark) | Server asked again for | Final group | Agrees with our parser and the TLS library |
|---|---|---|---|---|---|
| `cgr.dev/chainguard/wolfi-base:latest` | finding | X25519 | X25519MLKEM768 | X25519MLKEM768 | yes |
| `cgr.dev/chainguard/python:latest-dev` | finding | X25519 | X25519MLKEM768 | X25519MLKEM768 | yes |
| `cgr.dev/chainguard/node:latest-dev` | finding | X25519 | X25519MLKEM768 | X25519MLKEM768 | yes |
| `debian:trixie-slim` | control | X25519MLKEM768, X25519 | no | X25519MLKEM768 | yes |
| `python:3.14-slim` | control | X25519MLKEM768, X25519 | no | X25519MLKEM768 | yes |

## B. Real server images (default configs): what the server chose

| Server | `wolfi-base:latest` | `python:latest-dev` | `node:latest-dev` | `debian:trixie-slim` | `python:3.14-slim` |
|---|---|---|---|---|---|
| `nginx:stable` | X25519MLKEM768 (after asking again) | X25519MLKEM768 (after asking again) | X25519MLKEM768 (after asking again) | X25519MLKEM768 | X25519MLKEM768 |
| `nginx:mainline` | X25519MLKEM768 (after asking again) | X25519MLKEM768 (after asking again) | X25519MLKEM768 (after asking again) | X25519MLKEM768 | X25519MLKEM768 |
| `nginx:stable-alpine` | X25519MLKEM768 (after asking again) | X25519MLKEM768 (after asking again) | X25519MLKEM768 (after asking again) | X25519MLKEM768 | X25519MLKEM768 |
| `httpd:2.4` | X25519MLKEM768 (after asking again) | X25519MLKEM768 (after asking again) | X25519MLKEM768 (after asking again) | X25519MLKEM768 | X25519MLKEM768 |
| `haproxy:lts` | X25519MLKEM768 (after asking again) | X25519MLKEM768 (after asking again) | X25519MLKEM768 (after asking again) | X25519MLKEM768 | X25519MLKEM768 |
| `caddy:2` | X25519MLKEM768 (after asking again) | X25519MLKEM768 (after asking again) | X25519MLKEM768 (after asking again) | X25519MLKEM768 | X25519MLKEM768 |
| `traefik:v3` | X25519MLKEM768 (after asking again) | X25519MLKEM768 (after asking again) | X25519MLKEM768 (after asking again) | X25519MLKEM768 | X25519MLKEM768 |
| `envoyproxy/envoy:v1.40-latest` | X25519MLKEM768 (after asking again) | X25519MLKEM768 (after asking again) | X25519MLKEM768 (after asking again) | X25519MLKEM768 | X25519MLKEM768 |
