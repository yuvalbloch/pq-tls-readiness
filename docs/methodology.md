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

## Statuses (set only by `classify()` in `harness/run.py`)

| Status | Meaning |
|---|---|
| `pq` | default settings: a post-quantum group was negotiated |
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
- Behaviour against servers other than the reference server; HelloRetryRequest and split ClientHello edge cases.
- The reference server prefers post-quantum groups. A server that accepts the client's first key share without
  asking for a post-quantum one may negotiate classical even with a client that is shown as ✓ here.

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
