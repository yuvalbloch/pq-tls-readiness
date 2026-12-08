# Methodology

## What one test is

1. The nightly GitHub Actions machine (Ubuntu, Docker) pulls the image and records its digest.
2. A **reference server** runs on a private Docker network: `pqprobe` (`harness/probe`), a small Go program built with
   Go 1.27. It accepts every key-exchange group Go supports (`X25519MLKEM768`, `SecP256r1MLKEM768`,
   `SecP384r1MLKEM1024`, `MLKEM1024`, `X25519`, P-256, P-384, P-521), prefers the post-quantum ones, and answers each
   request with the negotiated group, the groups the client offered, the protocol and the cipher.
3. A container of the **image under test** runs `harness/clients/<runtime>.sh`, which makes one HTTPS request with the
   image's own runtime and TLS library:

   | Runtime | Client | How a group is requested |
   |---|---|---|
   | Python | `urllib` + `ssl` (the image's OpenSSL) | an OpenSSL config file named by `OPENSSL_CONF`, `Groups = …` |
   | Java | `SSLSocket` (the JDK's own JSSE), one class compiled with `--release 17` | `-Djdk.tls.namedGroups=…` |
   | Node.js | `https.get` (Node's bundled OpenSSL) | the `ecdhCurve` option |
   | Go | a small program built with the image's own toolchain; `go.mod` gets the toolchain's own `go` line | `tls.Config.CurvePreferences` |
   | Ruby | `OpenSSL::SSL::SSLSocket` (the image's OpenSSL) | `SSLContext#groups=` |
   | PHP | the curl extension (libcurl with the image's OpenSSL) | `CURLOPT_SSL_EC_CURVES` |
   | .NET | `HttpClient`, one program built for net8.0 with `RollForward=Major` (uses the image's OpenSSL on Linux) | an OpenSSL config file named by `OPENSSL_CONF` (.NET has no API for groups) |
   | OS images | `curl` from the distribution's own repository (installed if missing) | `curl --curves …` |

   **Images without a shell** (Google's distroless images) run the runtime directly (`python3`, `java`, `node`) with the
   same client program; an OpenSSL config file for Python is prepared in advance. Every client also reports the image's
   operating system (`/etc/os-release`), so a short tag such as `python:3.12` shows which OS it points to tonight.

4. **Server images** (nginx, HAProxy, Caddy) are tested the other way round: the image runs with a minimal config that sets
   only the certificate (`harness/servers/`), so its TLS settings stay at the defaults. `pqprobe client` connects with Go's
   default groups, or offering only the requested group.

## The three tests per image

| Test | Setting | Asked for |
|---|---|---|
| Default settings | none | any post-quantum group |
| P-384 + ML-KEM-1024 hybrid | the runtime's setting above | `SecP384r1MLKEM1024` |
| Pure ML-KEM-1024 (CNSA 2.0) | the runtime's setting above | `MLKEM1024` |

## Server images: one config line

Each server image is also started three more times with **one line** added to its config (from
`server_settings` in `harness/tests.json`, e.g. nginx `ssl_ecdh_curve SecP384r1MLKEM1024;`): turn post-quantum on,
set the CNSA hybrid, set pure ML-KEM-1024. The reference client then offers the wanted group. A line is shown as
a recommendation only if that handshake succeeded; otherwise the cell says the line did not work (log attached:
the server may have refused the setting or not started).

## How results are verified

1. **Two independent readings of each handshake.** `pqprobe` records the raw bytes that crossed the socket in both
   directions (the first 12 KB). `harness/wire.py`, a separate parser that does not use any TLS library, reads the
   ClientHello, HelloRetryRequest and ServerHello from those bytes. The group it reads must equal the group Go's TLS
   library reported; otherwise the test is a setup error, never a result.
2. **"Post-quantum by default" means the first offer.** ✓ PQ requires a post-quantum key share in the client's
   *first* ClientHello. Our reference server prefers post-quantum and asks again (HelloRetryRequest) if it isn't
   offered first; a client that gets post-quantum only that way is shown as "◐ PQ on retry": it costs one extra
   round trip, and it depends on the server asking. Checked on 2026-12-08 (`harness/confirm_first_offer.py`): the
   Chainguard images that show this were captured with tcpdump and read with Wireshark (same result as `wire.py`),
   and against all 8 server images here (default configs) every server asked again and the connection ended up
   post-quantum. A server that takes the client's first offer would get classical.
3. **Known-answer controls.** `controls` in `harness/tests.json` lists tests with certain answers (from vendor
   documentation and hand-run checks), e.g. Ubuntu 22.04 must be classical, Go 1.27 must do pure ML-KEM-1024. If any
   control comes out different, the run stops before publishing: the previous results stay online, the history is
   not changed, and the owner is alerted.
4. **"Fallback" must be provable.** `setting_checks` names, per runtime, one test that must succeed with the
   runtime's group setting (e.g. .NET on Ubuntu 26.04 asking for ML-KEM-1024 through `OPENSSL_CONF`). If that check
   fails, the runtime's "fallback" results are shown as "not tested", because the fault could be our method.

## Statuses (set only by `classify()` in `harness/run.py`)

| Status | Meaning |
|---|---|
| `pq` | default settings: a post-quantum group was negotiated, offered in the client's first message |
| `pq_hrr` | default settings: post-quantum only after our server asked again (HelloRetryRequest) |
| `classical` | default settings: connected with a classical group |
| `error` | default settings: could not connect |
| `yes` | asked for a group and got exactly it |
| `fallback` | asked for a post-quantum group and **silently** got a different one |
| `no` | asked for a group and the connection or setup failed with an error |
| `untested` | the runtime has no setting to request this group (for example a PHP build without `CURLOPT_SSL_EC_CURVES`) |
| `infra_error` | our setup failed (no result line); never replaces an earlier real result |

## Traps

Single tests of common configurations that lose post-quantum without an error (an old `go` line in `go.mod`, a
"hardened" Go curve list, `jdk.tls.namedGroups` on JDK 21, an OpenSSL config on OpenSSL 3.0, `ecdhCurve` on Node 20).
They run every night like the tables. A trap "still happens" when the status is `classical` or `fallback`.

## What is not measured

- Certificates: test certificates are throwaway ECDSA P-256, and certificate checking is off in the test clients.
  ML-DSA certificates are not tested yet.
- The rest of the CNSA 2.0 profile (AES-256 only, TLS 1.3 only).
- How each client behaves against servers other than the reference server. The first-offer rule above covers the
  most important difference (servers that don't ask again); the ClientHello size is recorded but middleboxes that
  break large ClientHellos are not simulated.
- An application's own TLS library or settings: the tests use the image's default runtime TLS client. An app that
  uses another library (e.g. OkHttp or Netty in Java) or sets its own groups can behave differently.

## Schedule

The run starts at 03:17 UTC. GitHub sometimes starts scheduled runs hours late or skips them, so a backup schedule at
15:47 UTC runs the tests only if no run has succeeded that day. A failed run is reported on the repository's
"Farm status" issue. The page warns when the data is more than two days old.

## Published files

Besides the table: one page per image (`images/<image>/`) with tonight's results, the operating system, the runtime and
TLS library version, the image digest and the history; `feed.xml` (RSS of status changes); `sitemap.xml`; and
`share.png`, a summary image regenerated every night.

## History

`history.json` on the `results` branch keeps, per test, a new entry only when the status, the negotiated group or the
runtime version changes, with the date and image digest. "What changed" on the site lists status changes.
