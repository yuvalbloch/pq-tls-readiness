"""Runs every test in tests.json with Docker and writes the site data.

    python harness/run.py --out build [--state state] [--only python] [--run-url URL]

- Client images connect to the reference server (pqprobe, Go) on a private Docker network.
- Server images are connected to by the reference client (pqprobe client).
- Every test writes a log: the exact docker command, the image digest and the full output.
- classify() is the ONLY place a status is set. It reads only what the TLS stack reported.

Outputs in --out: data/results.json and logs/<test id>.txt. History lives in --state/history.json
(kept on the repository's `results` branch by the nightly workflow).
"""
import argparse, datetime, json, os, re, shutil, subprocess, sys, time
from pathlib import Path

import wire

HERE = Path(__file__).resolve().parent
REF_IMAGE = "alpine:3.23"          # runs the static pqprobe binary
PROBE_GO = "golang:1.27"           # builds pqprobe
JAVA_BUILD = "eclipse-temurin:21-jdk"
DOTNET_BUILD = "mcr.microsoft.com/dotnet/sdk:8.0"
OPENSSL_CONF_TEMPLATE = ("openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_sect\n[ssl_sect]\n"
                         "system_default = sys\n[sys]\nGroups = {}\n")
OPENSSL_GROUP_SETTINGS = ["SecP384r1MLKEM1024", "MLKEM1024", "X25519MLKEM768:X25519"]
# Images without a shell: the runtime is started directly. {s} = the test's group setting.
DIRECT = {
    "python-direct": {"entrypoint": "/usr/bin/python3", "args": ["/h/clients/client.py"],
                      "env": lambda s: [f"OPENSSL_CONF=/work/conf/{slug(s)}.cnf"] if s else [],
                      "note": lambda s: f"SETTING OPENSSL_CONF with Groups = {s}"},
    "java-direct": {"entrypoint": "/usr/bin/java",
                    "args_for": lambda s: ([f"-Djdk.tls.namedGroups={s}"] if s else []) + ["-cp", "/work/java", "Sock", "https://pqref:8443/"],
                    "env": lambda s: [], "note": lambda s: f"SETTING -Djdk.tls.namedGroups={s}"},
    "node-direct": {"entrypoint": "/nodejs/bin/node", "args": ["/h/clients/client.js"],
                    "env": lambda s: [], "note": lambda s: f"SETTING tls ecdhCurve = {s}"},
}
NET = "pqnet"
TIMEOUT = 600


# ---------- result semantics (the only place a status is set) ----------

STATUSES = {
    "pq": "Post-quantum key exchange negotiated, offered in the client's first message",
    "pq_hrr": "Post-quantum after one extra round trip: the client offers it only when the server asks for it",
    "classical": "Connected, but with classical (not post-quantum) key exchange",
    "yes": "Negotiated exactly the requested group",
    "fallback": "Asked for a post-quantum group, silently got a different one",
    "no": "Refused: the requested group is not supported (failed loudly)",
    "error": "Connection failed with default settings",
    "untested": "Not tested: this runtime has no setting to request this group",
    "infra_error": "Our test setup had a problem; will be retried",
}


def is_pq(group):
    return bool(group) and "MLKEM" in group.upper()


def classify(wanted, res, kind="client"):
    """wanted: 'pq-any' (default settings) or a group name. res: parsed client output.
    A connected result counts only if the group read from the raw handshake bytes (wire.py) matches the group
    Go's TLS library reported; otherwise it is a setup problem, never a result."""
    if res.get("skip"):
        return "untested"
    if res.get("infra"):
        return "infra_error"
    group = res.get("group")
    if group and not res.get("error"):
        w = res.get("wire") or {}
        if w.get("error") or w.get("selected") != group:
            res["error"] = ("handshake bytes could not be checked: " + w["error"]) if w.get("error") else                 f"methods disagree: TLS library says {group}, handshake bytes say {w.get('selected')}"
            res["infra"] = True
            return "infra_error"
    if wanted == "pq-any":
        if res.get("error"):
            return "error"
        if not is_pq(group):
            return "classical"
        if kind == "client" and not res["wire"].get("first_flight_pq"):
            return "pq_hrr"
        return "pq"
    if res.get("error"):
        return "no"
    return "yes" if group == wanted else "fallback"


def parse_output(text):
    """Reads the VERSION / SETTING / RESULT / RESULT_ERR lines printed by a client script or pqprobe client."""
    res = {"version": None, "os": None, "settings": []}
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("OS "):
            res["os"] = line[3:].strip()
        elif line.startswith("SKIP"):
            res["skip"] = line[4:].strip() or "no setting"
        elif line.startswith("VERSION "):
            res["version"] = line[8:].strip()
        elif line.startswith("SETTING "):
            res["settings"].append(line[8:].strip())
        elif line.startswith("RESULT_ERR"):
            res["error"] = line[10:].strip() or "error"
        elif line.startswith("RESULT "):
            body = line[7:].strip()
            m = re.search(r"\{.*\}", body)
            try:
                j = json.loads(m.group(0)) if m else None
            except ValueError:
                j = None
            if not j or "group" not in j:
                res["error"] = "unexpected response: " + body[:300]
            else:
                res.update(group=j.get("group"), offered=j.get("offered"), tls=j.get("tls"), cipher=j.get("cipher"))
                res["wire"] = wire.parse(j["wire"]) if j.get("wire") else {"error": "no handshake bytes recorded"}
    if "group" not in res and "error" not in res and "skip" not in res:
        res["infra"] = True
        res["error"] = "no RESULT line (the test did not run to the end)"
    return res


# ---------- docker helpers ----------

def sh(cmd, timeout=TIMEOUT, check=False):
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed:\n{p.stdout}\n{p.stderr}")
    return p


def pull(image):
    for attempt in range(3):
        if sh(["docker", "pull", "-q", image]).returncode == 0:
            break
        time.sleep(10)
    p = sh(["docker", "image", "inspect", "--format", "{{index .RepoDigests 0}}", image])
    return p.stdout.strip().split("@")[-1] if p.returncode == 0 else None


def prepare(work, need=None):
    """need: runtimes whose helper must be built (None = all). Used by the GitHub Action to skip slow builds."""
    work.mkdir(parents=True, exist_ok=True)
    certs = work / "certs"
    certs.mkdir(exist_ok=True)
    o = ["openssl"]
    sh(o + ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(certs / "ca-key.pem"),
            "-out", str(certs / "ca.pem"), "-days", "7", "-subj", "/CN=pq-tls-readiness test CA"], check=True)
    sh(o + ["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", str(certs / "srv-key.pem"),
            "-out", str(certs / "srv.csr"), "-subj", "/CN=pqref"], check=True)
    (certs / "ext.cnf").write_text("subjectAltName=DNS:pqref,DNS:pqsrv,DNS:localhost\n")
    sh(o + ["x509", "-req", "-in", str(certs / "srv.csr"), "-CA", str(certs / "ca.pem"), "-CAkey", str(certs / "ca-key.pem"),
            "-CAcreateserial", "-out", str(certs / "srv.pem"), "-days", "7", "-extfile", str(certs / "ext.cnf")], check=True)
    (certs / "combined.pem").write_text((certs / "srv.pem").read_text() + (certs / "srv-key.pem").read_text())
    for f in certs.iterdir():
        f.chmod(0o644)  # throwaway test keys; server images run as non-root users
    pull(PROBE_GO)
    sh(["docker", "run", "--rm", "-v", f"{HERE / 'probe'}:/src:ro", "-v", f"{work}:/work", "-w", "/src",
        "-e", "CGO_ENABLED=0", "-e", "GOFLAGS=-buildvcs=false", "-e", "GOCACHE=/tmp/gocache",
        PROBE_GO, "go", "build", "-o", "/work/pqprobe", "."], check=True)
    if need is None or need & {"java", "java-direct"}:
        pull(JAVA_BUILD)
        sh(["docker", "run", "--rm", "-v", f"{HERE / 'clients'}:/h:ro", "-v", f"{work}:/work", JAVA_BUILD,
            "javac", "--release", "17", "-d", "/work/java", "/h/Sock.java"], check=True)
    if need is None or "dotnet" in need:
        # .NET client: built once for net8.0 (RollForward=Major runs it on every newer runtime).
        pull(DOTNET_BUILD)
        sh(["docker", "run", "--rm", "-v", f"{HERE / 'clients' / 'dotnet'}:/src:ro", "-v", f"{work}:/work",
            "-e", "DOTNET_CLI_TELEMETRY_OPTOUT=1", "-e", "DOTNET_NOLOGO=1", DOTNET_BUILD, "sh", "-c",
            "cp -r /src /tmp/b && cd /tmp/b && dotnet publish -c Release -o /work/dotnet --nologo -v q"], check=True)
    # OpenSSL config files for images without a shell (distroless): one per group setting.
    conf = work / "conf"
    conf.mkdir(exist_ok=True)
    for g in OPENSSL_GROUP_SETTINGS:
        (conf / f"{slug(g)}.cnf").write_text(OPENSSL_CONF_TEMPLATE.format(g))
    probe_version = sh(["docker", "run", "--rm", PROBE_GO, "go", "version"]).stdout.split()[2]
    sh(["docker", "network", "rm", NET])
    sh(["docker", "network", "create", NET], check=True)
    pull(REF_IMAGE)
    sh(["docker", "rm", "-f", "pqref"])
    sh(["docker", "run", "-d", "--name", "pqref", "--network", NET, "-v", f"{work}:/work:ro", REF_IMAGE,
        "/work/pqprobe", "server", ":8443", "/work/certs/srv.pem", "/work/certs/srv-key.pem"], check=True)
    for _ in range(30):
        p = sh(["docker", "run", "--rm", "--network", NET, "-v", f"{work}:/work:ro", REF_IMAGE, "/work/pqprobe", "client", "pqref:8443"])
        if p.stdout.startswith("RESULT "):
            return probe_version
        time.sleep(1)
    raise RuntimeError("reference server did not start:\n" + sh(["docker", "logs", "pqref"]).stdout)


def run_client(work, image, runtime, setting, go_mod=None, target="https://pqref:8443/"):
    d = DIRECT.get(runtime)
    cmd = ["docker", "run", "--rm", "--network", NET, "--entrypoint", d["entrypoint"] if d else "sh", "-u", "0",
           "-v", f"{HERE / 'clients'}:/h/clients:ro", "-v", f"{work}:/work:ro",
           "-e", f"TARGET={target}", "-e", f"PQ_SETTING={setting}"]
    if go_mod:
        cmd += ["-e", f"GO_MOD_VERSION={go_mod}"]
    if d:
        for e in d["env"](setting):
            cmd += ["-e", e]
        cmd += [image] + (d["args_for"](setting) if "args_for" in d else d["args"])
    else:
        cmd += [image, f"/h/clients/{runtime}.sh"]
    try:
        p = sh(cmd)
        out = ((d["note"](setting) + "\n") if d and setting else "") + p.stdout + ("\n--- stderr ---\n" + p.stderr if p.stderr.strip() else "")
    except subprocess.TimeoutExpired:
        out = "TIMEOUT"
    return cmd, out


# Server images: config templates (harness/servers/) and where they go in the container. "#GROUPS#" in a template
# is replaced by the one setting under test (nothing, or a server-specific default, for the default-settings test).
SERVER_SETUP = {
    "nginx": {"files": [("nginx.conf", "/etc/nginx/nginx.conf")],
              "version": ["sh", "-c", "nginx -V 2>&1 | grep -i 'openssl' | head -1"]},
    "httpd": {"files": [("httpd.conf", "/usr/local/apache2/conf/httpd.conf")], "version": ["httpd", "-v"]},
    "haproxy": {"files": [("haproxy.cfg", "/usr/local/etc/haproxy/haproxy.cfg")],
                "version": ["sh", "-c", "haproxy -vv 2>&1 | grep -iE '^HAProxy version|OpenSSL library' | tr '\\n' ' '"]},
    "caddy": {"files": [("Caddyfile", "/etc/caddy/Caddyfile")], "version": ["caddy", "version"]},
    "traefik": {"files": [("traefik.yml", "/etc/traefik/traefik.yml"), ("traefik-dynamic.yml", "/etc/traefik/dynamic.yml")],
                "version": ["traefik", "version"]},
    "envoy": {"files": [("envoy.yaml", "/etc/envoy/envoy.yaml")], "version": ["envoy", "--version"]},
}


def render_server_config(work, kind, tag, subst):
    """Writes the server's config files with the tested setting in place; returns docker -v arguments."""
    d = work / "srvconf" / f"{kind}-{tag}"
    d.mkdir(parents=True, exist_ok=True)
    mounts = []
    for name, dest in SERVER_SETUP[kind]["files"]:
        lines = (HERE / "servers" / name).read_text().splitlines()
        lines = [l if l.lstrip().startswith("# ") else l.replace("#GROUPS#", subst) for l in lines]
        (d / name).write_text("\n".join(lines) + "\n")
        (d / name).chmod(0o644)
        mounts += ["-v", f"{d / name}:{dest}:ro"]
    return mounts


def run_server(work, image, kind, probes, subst="", tag="default", line=None):
    """Starts the server image with its config (plus the tested setting), then connects with pqprobe once per
    entry in probes ({variant: CurveIDs the client offers, "" = Go's defaults})."""
    mounts = render_server_config(work, kind, tag, subst)
    sh(["docker", "rm", "-f", "pqsrv"])
    start = ["docker", "run", "-d", "--name", "pqsrv", "--network", NET, "-v", f"{work / 'certs'}:/certs:ro"] + mounts + [image]
    sh(start)
    out = {}
    try:
        ok = False
        for _ in range(20):
            p = sh(["docker", "run", "--rm", "--network", NET, "-v", f"{work}:/work:ro", REF_IMAGE, "/work/pqprobe", "client", "pqsrv:8443"])
            if p.stdout.startswith("RESULT"):
                ok = True
                break
            time.sleep(1)
        version = sh(["docker", "exec", "pqsrv"] + SERVER_SETUP[kind]["version"]).stdout.strip().replace("\n", " ")
        logs = (lambda p: (p.stdout + p.stderr)[-3000:])(sh(["docker", "logs", "pqsrv"]))
        for vid, ids in probes.items():
            cmd = ["docker", "run", "--rm", "--network", NET, "-v", f"{work}:/work:ro", REF_IMAGE, "/work/pqprobe", "client", "pqsrv:8443"] + ([ids] if ids else [])
            p = sh(cmd)
            text = (f"VERSION {version}\n" if version else "") + (f"SETTING server config: {line}\n" if line else "") + \
                (f"SETTING reference client offers only CurveID(s) {ids}\n" if ids else "") + p.stdout + p.stderr
            if not ok or not p.stdout.startswith("RESULT "):
                text += ("\n(the server did not come up with this config)" if not ok else "") + "\n--- server log (end) ---\n" + logs
            out[vid] = (start, cmd, text)
    finally:
        sh(["docker", "rm", "-f", "pqsrv"])
    return out


# ---------- one run ----------

def write_log(logdir, tid, header, cmds, text):
    lines = [f"# {tid}", *header, ""]
    for c in cmds:
        lines.append("$ " + " ".join(c) if c != ["(not run)"] else "(not run)")
    lines += ["", text.rstrip(), ""]
    (logdir / f"{tid}.txt").write_text("\n".join(lines), encoding="utf-8")


def record(rows, logdir, today, *, tid, kind, family, image, runtime, variant, wanted, setting, digest, cmds, text, extra=None):
    res = parse_output(text)
    status = classify(wanted, res, kind)
    header = [f"date: {today}", f"image: {image}", f"digest: {digest}", f"variant: {variant}",
              f"wanted: {wanted}", f"status: {status} ({STATUSES[status]})"]
    write_log(logdir, tid, header, cmds, text)
    row = {"id": tid, "kind": kind, "family": family, "image": image, "runtime": runtime, "variant": variant,
           "wanted": wanted, "setting": setting, "status": status, "group": res.get("group"), "offered": res.get("offered"),
           "tls": res.get("tls"), "cipher": res.get("cipher"), "version": res.get("version"), "os": res.get("os"),
           "settings": res["settings"], "error": res.get("error") or res.get("skip"), "digest": digest, "log": f"{tid}.txt",
           "wire": {k: v for k, v in (res.get("wire") or {}).items() if k != "client_groups"} or None}
    row.update(extra or {})
    rows.append(row)
    print(f"{status:12} {tid}  {res.get('group') or (res.get('error') or '')[:80]}", flush=True)


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def run_all(spec, work, logdir, today, only=None):
    rows = []
    variants = spec["variants"]
    for c in spec["clients"]:
        if only and only not in c["image"]:
            continue
        digest = pull(c["image"])
        for vid, v in variants.items():
            setting = v["setting"].get(c["runtime"].split("-")[0])
            if setting is None:  # this runtime has no way to request the group: recorded, not run
                cmd, text = ["(not run)"], "SKIP this runtime has no setting to request this key-exchange group"
            else:
                cmd, text = run_client(work, c["image"], c["runtime"], setting)
            record(rows, logdir, today, tid=f"client-{slug(c['image'])}-{vid}", kind="client", family=c["family"], image=c["image"],
                   runtime=c["runtime"], variant=vid, wanted=v["wanted"], setting=setting, digest=digest, cmds=[cmd], text=text,
                   extra={"note": c.get("note")})
    ss = spec.get("server_settings", {})
    for s in spec["servers"]:
        if only and only not in s["image"]:
            continue
        digest = pull(s["image"])
        kind_set = ss.get(s["kind"], {})
        out = run_server(work, s["image"], s["kind"], {vid: v["setting"]["probe"] for vid, v in variants.items()},
                         subst=kind_set.get("_default", ""))
        for vid, (start, cmd, text) in out.items():
            record(rows, logdir, today, tid=f"server-{slug(s['image'])}-{vid}", kind="server", family=s["family"], image=s["image"],
                   runtime=s["kind"], variant=vid, wanted=variants[vid]["wanted"], setting=variants[vid]["setting"]["probe"],
                   digest=digest, cmds=[start, cmd], text=text)
        # One config line per test: does adding it give the server this group? Shown as a recommendation only if it worked.
        for vid, cv in ss.get("variants", {}).items():
            cfg = kind_set.get(vid)
            tid = f"server-{slug(s['image'])}-{vid}"
            if not cfg:
                record(rows, logdir, today, tid=tid, kind="server", family=s["family"], image=s["image"], runtime=s["kind"],
                       variant=vid, wanted=cv["wanted"], setting=None, digest=digest, cmds=[["(not run)"]],
                       text="SKIP no configuration setting known for this server")
                continue
            o = run_server(work, s["image"], s["kind"], {vid: cv["probe"]}, subst=cfg.get("subst", cfg["line"]), tag=vid, line=cfg["line"])
            start, cmd, text = o[vid]
            record(rows, logdir, today, tid=tid, kind="server", family=s["family"], image=s["image"], runtime=s["kind"],
                   variant=vid, wanted=cv["wanted"], setting=cfg["line"], digest=digest, cmds=[start, cmd], text=text)
    for t in spec["traps"]:
        if only and only not in t["image"]:
            continue
        digest = pull(t["image"])
        cmd, text = run_client(work, t["image"], t["runtime"], t.get("setting", ""), t.get("go_mod"))
        record(rows, logdir, today, tid=f"trap-{t['id']}", kind="trap", family="Traps", image=t["image"], runtime=t["runtime"],
               variant=t["id"], wanted=t["wanted"], setting=t.get("setting", ""), digest=digest, cmds=[cmd], text=text,
               extra={k: t[k] for k in ("title", "explain", "fix")})
    return rows


# ---------- verification ----------

def apply_setting_checks(rows, spec):
    """For each runtime, one test must show that the runtime's way of requesting a group works. If it doesn't,
    a 'fallback' result of that runtime could be our method's fault rather than the runtime's, so it is not counted."""
    by_id = {r["id"]: r for r in rows}
    out = {}
    for rt, tid in spec.get("setting_checks", {}).items():
        r = by_id.get(tid)
        ok = bool(r) and r["status"] == "yes"
        out[rt] = {"check": tid, "status": r["status"] if r else "missing", "ok": ok}
        if ok or not r:
            continue
        for x in rows:
            if x["runtime"] == rt and x["status"] == "fallback":
                x["status"] = "untested"
                x["error"] = (f"Not counted: tonight we could not confirm that this runtime's group setting works "
                              f"(check {tid} = {r['status']}), so a fallback might be our method's fault.")
    return out


def check_controls(rows, spec):
    """Known answers. Returns (results, failures). Any failure freezes the night: nothing is published."""
    by_id = {r["id"]: r for r in rows}
    res, fails = [], []
    for c in spec.get("controls", []):
        r = by_id.get(c["id"])
        got = r["status"] if r else "missing"
        ok = got == c["expect"]
        res.append({**c, "got": got, "ok": ok})
        if not ok:
            fails.append(res[-1])
    return res, fails


# ---------- history and export ----------

def signature(r):
    return [r["status"], r["group"], r["version"]]


def merge_history(history, rows, today):
    """history: {test id: [{date, status, group, version, digest}, ...]}. A new entry only when the outcome changes.
    An infra_error never replaces a real result."""
    news = []
    for r in rows:
        h = history.setdefault(r["id"], [])
        if r["status"] == "infra_error" and h:
            r["stale"] = True
            last = h[-1]
            r.update(status=last["status"], group=last["group"], version=last["version"], os=last.get("os"))
            r["since"], r["first_seen"], r["history"] = last["date"], h[0]["date"], h[-12:]
            continue
        if not h or signature(h[-1]) != signature(r):
            if h and h[-1]["status"] != r["status"]:
                news.append({"date": today, "id": r["id"], "image": r["image"], "variant": r["variant"],
                             "from": h[-1]["status"], "to": r["status"]})
            h.append({"date": today, "status": r["status"], "group": r["group"], "version": r["version"],
                      "os": r.get("os"), "digest": r["digest"]})
        r["since"] = h[-1]["date"]
        r["first_seen"] = h[0]["date"]
        r["history"] = h[-12:]
    return news


def export(out, rows, spec, news_all, today, probe_version, run_url, checks=None, runs=None):
    data = {"runs": (runs or [])[-60:],
        "generated": today, "run_url": run_url, "reference": f"pqprobe built with {probe_version}", "checks": checks or {},
        "statuses": STATUSES,
        "variants": {k: {"label": v["label"], "wanted": v["wanted"]} for k, v in spec["variants"].items()},
        "rows": rows, "news": news_all[-60:],
    }
    (out / "data").mkdir(parents=True, exist_ok=True)
    (out / "data" / "results.json").write_text(json.dumps(data, indent=1), encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="build")
    ap.add_argument("--state", default="state")
    ap.add_argument("--work", default="/tmp/pqwork")
    ap.add_argument("--only")
    ap.add_argument("--run-url", default="")
    a = ap.parse_args()
    out, state, work = Path(a.out), Path(a.state), Path(a.work)
    if out.exists():
        shutil.rmtree(out)
    logdir = out / "logs"
    logdir.mkdir(parents=True)
    state.mkdir(parents=True, exist_ok=True)
    today = datetime.date.today().isoformat()
    spec = json.loads((HERE / "tests.json").read_text())
    probe_version = prepare(work)
    try:
        rows = run_all(spec, work, logdir, today, a.only)
    finally:
        sh(["docker", "rm", "-f", "pqref"])
        sh(["docker", "network", "rm", NET])
    checks = {}
    if not a.only:
        controls, fails = check_controls(rows, spec)
        checks = {"controls": controls, "settings": apply_setting_checks(rows, spec),
                  "wire_confirmed": sum(bool(r.get("wire") and r["wire"].get("selected")) and r["status"] != "infra_error" for r in rows),
                  "connected": sum(bool(r.get("group")) for r in rows)}
        (out / "checks.json").write_text(json.dumps(checks, indent=1))
        if fails:
            print("CONTROLS FAILED: tonight's results are frozen and will not be published.")
            for f in fails:
                print(f"  {f['id']}: expected {f['expect']}, got {f['got']}  ({f['why']})")
            sys.exit(3)
    hist_file, news_file = state / "history.json", state / "news.json"
    history = json.loads(hist_file.read_text()) if hist_file.exists() else {}
    news_all = json.loads(news_file.read_text()) if news_file.exists() else []
    news_all += merge_history(history, rows, today)
    hist_file.write_text(json.dumps(history, indent=1))
    # Dates of complete, verified runs (controls passed). Badges count them to require several stable nights.
    runs_file = state / "runs.json"
    runs = json.loads(runs_file.read_text()) if runs_file.exists() else []
    if not a.only and today not in runs:
        runs.append(today)
    runs_file.write_text(json.dumps(runs))
    news_file.write_text(json.dumps(news_all, indent=1))
    export(out, rows, spec, news_all, today, probe_version, a.run_url, checks, runs)
    bad = sum(r["status"] == "infra_error" for r in rows)
    print(f"{len(rows)} tests, {bad} infra errors")
    sys.exit(1 if rows and bad > len(rows) / 4 else 0)


if __name__ == "__main__":
    main()
