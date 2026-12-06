# Is your base image post-quantum?

A table, re-run every night, of whether popular official Docker images negotiate **post-quantum TLS key exchange (ML-KEM)**:

- with **default settings** (no TLS configuration at all),
- when asked for the **CNSA 2.0** groups: the `SecP384r1MLKEM1024` hybrid and pure `MLKEM1024`,
- and where a request for post-quantum is **silently ignored**: the connection works, but with classical crypto.

**Site:** https://yuvalbloch.github.io/pq-tls-readiness/

Images covered: Python, Eclipse Temurin (Java), Node.js, Go, Debian, Ubuntu, Alpine, Red Hat UBI and curl as clients;
nginx, HAProxy and Caddy as servers. Plus a "Traps" list: common ways post-quantum gets lost without an error,
re-tested every night.

## How it works

Each image runs a tiny HTTPS client **inside the image**, with the image's own runtime and TLS library, against a reference
server that supports every post-quantum group and reports what was negotiated. Every result links to a log with the exact
`docker` command and the image digest. Details: [docs/methodology.md](docs/methodology.md).

```
python3 harness/run.py --out build --state state       # needs Docker and openssl; ~15 min
python3 harness/run.py --out build --only python       # just some images
```

`harness/tests.json` lists every image, test and trap. To add an image, add a line there, or
[open an issue](https://github.com/yuvalbloch/pq-tls-readiness/issues/new).

## Rules

- Every status comes from a real handshake. Nobody (human or AI) sets a status by hand; `classify()` in `harness/run.py`
  is the only place a status is set, and it reads only what the TLS stack reported.
- A failure of our own setup is shown as `?` and never replaces an earlier real result.
- Results are tied to an image digest; when a tag moves, a changed result is recorded with its date.

Built as an experiment in AI-driven development: an AI (Claude) wrote the code; Yuval Bloch reviewed and approved each step.

MIT licence.
