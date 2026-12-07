"""Reads the start of a TLS handshake from raw bytes, independently of any TLS library.

The probe records the exact bytes that crossed the socket in each direction. This file parses the unencrypted part
(ClientHello, HelloRetryRequest, ServerHello, and in TLS 1.2 the ServerKeyExchange) with its own code, so the
negotiated group can be checked against what Go's TLS library reported. It also answers a question the TLS library
does not expose: which groups the client sent a key share for in its FIRST ClientHello, i.e. whether a server that
simply accepts the client's first offer would get post-quantum.
"""
import base64, hashlib, struct

# IANA TLS Supported Groups registry; names match Go's tls.CurveID strings, which the probe reports.
GROUPS = {
    0x0017: "CurveP256", 0x0018: "CurveP384", 0x0019: "CurveP521", 0x001D: "X25519", 0x001E: "X448",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
}
HRR_RANDOM = hashlib.sha256(b"HelloRetryRequest").digest()
EXT_SUPPORTED_GROUPS, EXT_KEY_SHARE, EXT_SUPPORTED_VERSIONS = 10, 51, 43


def gname(g):
    return GROUPS.get(g, f"CurveID({g})")


def is_pq_name(n):
    n = (n or "").upper()
    return "MLKEM" in n or "KYBER" in n


def handshake_messages(data):
    """Plaintext handshake messages (type, body) from a byte stream of TLS records, in order. Stops at the first
    encrypted record. Reassembles messages split across records (post-quantum ClientHellos often are)."""
    msgs, buf, i = [], b"", 0
    while i + 5 <= len(data):
        ctype, _ver, length = data[i], data[i + 1:i + 3], struct.unpack(">H", data[i + 3:i + 5])[0]
        frag = data[i + 5:i + 5 + length]
        if len(frag) < length:
            break
        i += 5 + length
        if ctype == 20:          # ChangeCipherSpec (TLS 1.3 compatibility mode): skip
            continue
        if ctype != 22:          # alert or encrypted application data: the readable part is over
            if ctype == 21 and len(frag) >= 2:
                msgs.append(("alert", frag))
            break
        buf += frag
        while len(buf) >= 4:
            mlen = int.from_bytes(buf[1:4], "big")
            if len(buf) < 4 + mlen:
                break
            msgs.append((buf[0], buf[4:4 + mlen]))
            buf = buf[4 + mlen:]
    return msgs


def extensions(body, off):
    out = {}
    if off + 2 > len(body):
        return out
    total = struct.unpack(">H", body[off:off + 2])[0]
    off += 2
    end = min(off + total, len(body))
    while off + 4 <= end:
        et, el = struct.unpack(">HH", body[off:off + 4])
        out[et] = body[off + 4:off + 4 + el]
        off += 4 + el
    return out


def parse_client_hello(body):
    off = 2 + 32                                   # version, random
    off += 1 + body[off]                           # session id
    off += 2 + struct.unpack(">H", body[off:off + 2])[0]   # cipher suites
    off += 1 + body[off]                           # compression methods
    ext = extensions(body, off)
    groups, shares = [], []
    if EXT_SUPPORTED_GROUPS in ext:
        e = ext[EXT_SUPPORTED_GROUPS]
        groups = [gname(struct.unpack(">H", e[j:j + 2])[0]) for j in range(2, 2 + struct.unpack(">H", e[:2])[0], 2)]
    if EXT_KEY_SHARE in ext:
        e, j = ext[EXT_KEY_SHARE], 2
        while j + 4 <= len(e):
            g, kl = struct.unpack(">HH", e[j:j + 4])
            shares.append(gname(g))
            j += 4 + kl
    return {"groups": groups, "key_shares": shares}


def parse_server_hello(body):
    random = body[2:34]
    off = 34
    off += 1 + body[off]                           # session id
    cipher = struct.unpack(">H", body[off:off + 2])[0]
    off += 3                                       # cipher + compression
    ext = extensions(body, off)
    hrr = random == HRR_RANDOM
    group, tls13 = None, EXT_SUPPORTED_VERSIONS in ext
    if EXT_KEY_SHARE in ext:
        group = gname(struct.unpack(">H", ext[EXT_KEY_SHARE][:2])[0])
    return {"hrr": hrr, "group": group, "tls13": tls13, "cipher": cipher}


def parse(wire):
    """wire: {"c2s": base64, "s2c": base64}. Returns a summary, or {"error": ...} if the bytes can't be read."""
    try:
        c2s, s2c = base64.b64decode(wire.get("c2s") or ""), base64.b64decode(wire.get("s2c") or "")
        cmsgs = [m for m in handshake_messages(c2s) if m[0] == 1]
        smsgs = handshake_messages(s2c)
        if not cmsgs:
            return {"error": "no ClientHello in the recorded bytes"}
        first = parse_client_hello(cmsgs[0][1])
        out = {"first_key_shares": first["key_shares"], "client_groups": first["groups"], "hrr": False,
               "client_hellos": len(cmsgs), "client_hello_bytes": len(cmsgs[0][1]) + 4,
               "first_flight_pq": any(is_pq_name(s) for s in first["key_shares"])}
        selected = None
        for t, body in smsgs:
            if t == 2:
                sh = parse_server_hello(body)
                if sh["hrr"]:
                    out["hrr"], out["hrr_group"] = True, sh["group"]
                    continue
                selected = sh["group"]
                out["tls13"] = sh["tls13"]
            elif t == 12 and selected is None and len(body) >= 3 and body[0] == 3:   # TLS 1.2 ServerKeyExchange, named curve
                selected = gname(struct.unpack(">H", body[1:3])[0])
        if len(cmsgs) > 1:
            out["second_key_shares"] = parse_client_hello(cmsgs[1][1])["key_shares"]
        out["selected"] = selected
        if selected is None:
            out["error"] = "no ServerHello key share in the recorded bytes"
        return out
    except Exception as e:  # malformed or truncated bytes: never guess
        return {"error": f"could not parse the handshake bytes: {e!r}"}
