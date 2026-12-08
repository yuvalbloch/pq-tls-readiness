# Is your base image post-quantum?

A table, re-run every night, of whether popular official Docker images negotiate **post-quantum TLS key exchange (ML-KEM)**:

- with **default settings** (no TLS configuration at all),
- when asked for the **CNSA 2.0** groups: the `SecP384r1MLKEM1024` hybrid and pure `MLKEM1024`,
- and where a request for post-quantum is **silently ignored**: the connection works, but with classical crypto.

**Site:** https://yuvalbloch.github.io/pq-tls-readiness/

Images covered (about 90): Python, Eclipse Temurin (Java), Node.js, Go, Ruby, PHP and .NET, including the short tags
people actually write (`python:3.12`, `node:22`, `eclipse-temurin:21`), Google distroless and Chainguard images; Debian,
Ubuntu, Alpine, Red Hat UBI, Rocky, Alma, Amazon Linux, Fedora and Wolfi with curl; nginx, Apache httpd, HAProxy, Caddy, Traefik and Envoy as servers, with the one config line that turns post-quantum or CNSA 2.0 on.
Plus a "Traps" list: common ways post-quantum gets lost without an error, re-tested every night.

Every image has its own page with history, e.g. `images/python-3-12-slim/`. Changes are in `feed.xml` (RSS).

## GitHub Action

Run the same test on **your own** image in CI:

```yaml
- uses: yuvalbloch/pq-tls-readiness@v1
  with:
    image: my-org/my-service:latest   # the image you just built
    require: pq                       # none | pq | cnsa-hybrid | cnsa
    # runtime: auto                   # python, java, node, go, ruby, php, dotnet, curl, python-direct, java-direct, node-direct
    # badge-path: badges/pq.svg       # optional: write a badge of the result
```

The step makes a real TLS handshake from inside the image with its own runtime, reads the negotiated group twice
(TLS library and raw handshake bytes), and runs two known-answer controls first; if a control fails it reports a setup
problem, never a result. It fails only according to `require`. Outputs: `default-status` (`pq`, `pq_hrr`,
`classical`, `error`), `default-group`, `cnsa-hybrid`, `cnsa-pure`. It tests the image's default runtime TLS client,
not your application's own TLS settings.

**Badges:** every image page has a README badge that states the measured group and the date. It turns green only after
the same post-quantum result on 3 nightly runs in a row ("confirming" until then); a CNSA badge that works only with
the hybrid is yellow.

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
