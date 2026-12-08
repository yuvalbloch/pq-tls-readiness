"""One-off confirmation of the "PQ on retry" finding, with methods independent of the nightly ones.

    python harness/confirm_first_offer.py --out confirm

A. Wireshark's own parser: capture the real traffic between each client and our reference server with tcpdump,
   and read the ClientHello / HelloRetryRequest / ServerHello with tshark. Shares no code with harness/wire.py.
B. Real servers: connect each client to each server image from tests.json (default configs) through a relay that
   only copies bytes, and record which group the real server chose and whether it asked again.

Clients: the images marked "PQ on retry", plus two images that lead with post-quantum, as controls.
Writes confirm/confirm.json, confirm/confirm.md (also to the GitHub job summary) and confirm/pcap/*.pcap.
"""
import argparse, json, os, subprocess, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run, wire

CLIENTS = [
    ("cgr.dev/chainguard/wolfi-base:latest", "curl", "finding"),
    ("cgr.dev/chainguard/python:latest-dev", "python", "finding"),
    ("cgr.dev/chainguard/node:latest-dev", "node", "finding"),
    ("debian:trixie-slim", "curl", "control"),
    ("python:3.14-slim", "python", "control"),
]
NETSHOOT = "nicolaka/netshoot:latest"


def sh(cmd, timeout=600):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def name_of(v):
    v = v.strip()
    if not v:
        return None
    try:
        return wire.gname(int(v, 0))
    except ValueError:
        return v


def tshark_read(pcapdir, fname):
    """Handshake messages as Wireshark sees them: [(type, [key share groups], selected_group)]."""
    p = sh(["docker", "run", "--rm", "-v", f"{pcapdir}:/cap:ro", NETSHOOT, "tshark", "-r", f"/cap/{fname}",
            "-d", "tcp.port==8443,tls", "-Y", "tls.handshake.type==1 || tls.handshake.type==2", "-T", "fields",
            "-e", "tls.handshake.type", "-e", "tls.handshake.extensions_key_share_group",
            "-e", "tls.handshake.extensions_key_share_selected_group", "-E", "separator=;", "-E", "aggregator=,"])
    msgs = []
    for line in p.stdout.splitlines():
        parts = (line.split(";") + ["", "", ""])[:3]
        for t in parts[0].split(","):  # several handshake messages can share one frame
            msgs.append((t.strip(), [name_of(x) for x in parts[1].split(",") if x.strip()], name_of(parts[2])))
    return msgs, p.stdout + p.stderr


def part_a(work, out):
    pcapdir = out / "pcap"
    pcapdir.mkdir(parents=True, exist_ok=True)
    os.chmod(pcapdir, 0o777)
    run.pull(NETSHOOT)
    res = []
    for img, rt, role in CLIENTS:
        f = f"{run.slug(img)}.pcap"
        sh(["docker", "rm", "-f", "pqcap"])
        sh(["docker", "run", "-d", "--name", "pqcap", "--net", "container:pqref", "-v", f"{pcapdir}:/cap", NETSHOOT,
            "tcpdump", "-i", "any", "-U", "-s", "0", "-w", f"/cap/{f}", "tcp", "port", "8443"])
        time.sleep(3)
        run.pull(img)
        _, text = run_client_text(work, img, rt)
        time.sleep(2)
        sh(["docker", "stop", "-t", "3", "pqcap"])
        sh(["docker", "rm", "-f", "pqcap"])
        msgs, raw = tshark_read(pcapdir, f)
        chs = [m for m in msgs if m[0] == "1"]
        shs = [m for m in msgs if m[0] == "2"]
        hrr = [m for m in shs if m[2]]
        final = [m for m in shs if not m[2] and m[1]]
        ours = run.parse_output(text)
        r = {"image": img, "role": role, "pcap": f,
             "wireshark_first_key_shares": chs[0][1] if chs else None,
             "wireshark_client_hellos": len(chs),
             "wireshark_hrr_group": hrr[0][2] if hrr else None,
             "wireshark_selected": final[-1][1][0] if final else None,
             "ours_first_key_shares": (ours.get("wire") or {}).get("first_key_shares"),
             "ours_hrr": (ours.get("wire") or {}).get("hrr"),
             "ours_selected": (ours.get("wire") or {}).get("selected"),
             "tls_library_said": ours.get("group"), "tshark_output": raw[-2000:]}
        r["agree"] = (r["wireshark_first_key_shares"] == r["ours_first_key_shares"] and
                      r["wireshark_selected"] == r["ours_selected"] == r["tls_library_said"] and
                      bool(r["wireshark_hrr_group"]) == bool(r["ours_hrr"]))
        res.append(r)
        print("A", img, r["wireshark_first_key_shares"], "HRR:", r["wireshark_hrr_group"], "->", r["wireshark_selected"], "agree:", r["agree"], flush=True)
    return res


def run_client_text(work, img, rt, target="https://pqref:8443/"):
    cmd, text = run.run_client(work, img, rt, "", target=target)
    return cmd, text


def part_b(work, spec):
    res = []
    ss = spec.get("server_settings", {})
    for s in spec["servers"]:
        run.pull(s["image"])
        mounts = run.render_server_config(work, s["kind"], "confirm", ss.get(s["kind"], {}).get("_default", ""))
        sh(["docker", "rm", "-f", "pqsrv", "pqrelay"])
        sh(["docker", "run", "-d", "--name", "pqsrv", "--network", run.NET, "-v", f"{work / 'certs'}:/certs:ro"] + mounts + [s["image"]])
        for _ in range(20):
            if sh(["docker", "run", "--rm", "--network", run.NET, "-v", f"{work}:/work:ro", run.REF_IMAGE, "/work/pqprobe",
                   "client", "pqsrv:8443"]).stdout.startswith("RESULT "):
                break
            time.sleep(1)
        sh(["docker", "run", "-d", "--name", "pqrelay", "--network", run.NET, "-v", f"{work}:/work:ro", run.REF_IMAGE,
            "/work/pqprobe", "relay", ":8443", "pqsrv:8443"])
        time.sleep(2)
        for img, rt, role in CLIENTS:
            before = relay_lines()
            run_client_text(work, img, rt, target="https://pqrelay:8443/")
            time.sleep(1)
            new = relay_lines()[len(before):]
            w = {}
            for line in new:
                j = json.loads(line)
                if j.get("wire"):
                    w = wire.parse(j["wire"])
                    if w.get("selected"):
                        break
            r = {"server": s["image"], "client": img, "role": role, "first_key_shares": w.get("first_key_shares"),
                 "server_asked_again": w.get("hrr"), "selected": w.get("selected"), "error": w.get("error") if w else "no connection seen"}
            res.append(r)
            print("B", s["image"], img, r["first_key_shares"], "HRR:", r["server_asked_again"], "->", r["selected"], r["error"] or "", flush=True)
        sh(["docker", "rm", "-f", "pqsrv", "pqrelay"])
    return res


def relay_lines():
    p = sh(["docker", "logs", "pqrelay"])
    return [l[6:] for l in (p.stdout + p.stderr).splitlines() if l.startswith("RELAY ")]


def report(a, b):
    L = ["# Confirmation: does a 'PQ on retry' client end up classical?", "",
         "## A. Wireshark (tshark) reading of the real traffic vs. our own parser", "",
         "| Client | Role | First key share (Wireshark) | Server asked again for | Final group | Agrees with our parser and the TLS library |",
         "|---|---|---|---|---|---|"]
    for r in a:
        L.append(f"| `{r['image']}` | {r['role']} | {', '.join(r['wireshark_first_key_shares'] or []) or '—'} | "
                 f"{r['wireshark_hrr_group'] or 'no'} | {r['wireshark_selected'] or '—'} | {'yes' if r['agree'] else '**NO**'} |")
    L += ["", "## B. Real server images (default configs): what the server chose", ""]
    servers = list(dict.fromkeys(r["server"] for r in b))
    clients = [c[0] for c in CLIENTS]
    L.append("| Server | " + " | ".join(f"`{c.split('/')[-1]}`" for c in clients) + " |")
    L.append("|---|" + "---|" * len(clients))
    for s in servers:
        cells = []
        for c in clients:
            r = next((x for x in b if x["server"] == s and x["client"] == c), None)
            if not r or not r["selected"]:
                cells.append("no result")
            else:
                cells.append(f"{r['selected']}{' (after asking again)' if r['server_asked_again'] else ''}")
        L.append(f"| `{s}` | " + " | ".join(cells) + " |")
    return "\n".join(L) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="confirm")
    ap.add_argument("--work", default="/tmp/pqwork")
    a = ap.parse_args()
    out, work = Path(a.out).resolve(), Path(a.work)
    out.mkdir(parents=True, exist_ok=True)
    spec = json.loads((run.HERE / "tests.json").read_text())
    run.prepare(work)
    try:
        ra = part_a(work, out)
        rb = part_b(work, spec)
    finally:
        sh(["docker", "rm", "-f", "pqref", "pqsrv", "pqrelay", "pqcap"])
        sh(["docker", "network", "rm", run.NET])
    (out / "confirm.json").write_text(json.dumps({"wireshark": ra, "real_servers": rb}, indent=1))
    md = report(ra, rb)
    (out / "confirm.md").write_text(md)
    print(md)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(md)


if __name__ == "__main__":
    main()
