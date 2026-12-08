"""Checks one Docker image, the way the nightly table does. Used by the GitHub Action (action.yml).

Environment (set by action.yml):
  IMAGE        the image to test (required), e.g. my-org/my-service:latest
  RUNTIME      auto | python | java | node | go | ruby | php | dotnet | curl | python-direct | java-direct | node-direct
  REQUIRE      none | pq | cnsa-hybrid | cnsa   (what makes the step fail)
  BADGE_PATH   optional: write a badge SVG of the result here
  WORK         work folder (default /tmp/pqcheck)

The same rules as the table apply: the negotiated group is read twice (TLS library + raw handshake bytes), two
known-answer controls must pass before any result is trusted, and a "fallback" is reported only if the runtime's
setting is shown to work on another image. Exit code: 0 = passed REQUIRE, 1 = failed REQUIRE, 2 = test setup problem.
"""
import json, os, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import badge as B
import run

CONTROLS = [("debian:trixie-slim", "curl", "pq"), ("ubuntu:22.04", "curl", "classical")]
DETECT = ("java", "dotnet", "node", "python3", "python", "ruby", "php", "go", "curl")
NAMES = {"default": "Default settings", "hybrid1024": "CNSA 2.0 hybrid (SecP384r1MLKEM1024)", "mlkem1024": "CNSA 2.0 pure ML-KEM-1024"}
SYM = {"pq": "✅ post-quantum", "pq_hrr": "✅ post-quantum after one extra round trip", "classical": "❌ classical",
       "yes": "✅ works", "fallback": "⚠️ silently fell back to classical", "no": "➖ not supported (fails with an error)",
       "error": "❌ could not connect", "untested": "➖ not tested", "infra_error": "❓ test setup problem"}


def detect_runtime(image):
    p = run.sh(["docker", "run", "--rm", "--entrypoint", "sh", "-u", "0", image, "-c",
                "for x in " + " ".join(DETECT) + "; do command -v $x >/dev/null 2>&1 && echo $x && break; done"])
    found = p.stdout.strip().splitlines()
    if p.returncode != 0 or not found:
        return None
    return {"python3": "python"}.get(found[0], found[0])


def one(work, image, rt, vid, variant):
    setting = variant["setting"].get(rt.split("-")[0])
    if setting is None:
        return {"status": "untested", "group": None, "error": "no setting for this runtime"}
    cmd, text = run.run_client(work, image, rt, setting)
    res = run.parse_output(text)
    status = run.classify(variant["wanted"], res, "client")
    return {"status": status, "group": res.get("group"), "error": res.get("error"), "version": res.get("version"),
            "os": res.get("os"), "first_key_shares": (res.get("wire") or {}).get("first_key_shares"), "log": text}


def out(name, value):
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as f:
            f.write(f"{name}={value}\n")


def summary(md):
    print(md)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(md + "\n")


def main():
    image = os.environ.get("IMAGE", "").strip()
    rt = os.environ.get("RUNTIME", "auto").strip() or "auto"
    require = os.environ.get("REQUIRE", "none").strip() or "none"
    work = Path(os.environ.get("WORK", "/tmp/pqcheck"))
    if not image:
        print("::error::input 'image' is required")
        return 2
    if require not in ("none", "pq", "cnsa-hybrid", "cnsa"):
        print(f"::error::input 'require' must be none, pq, cnsa-hybrid or cnsa (got {require})")
        return 2
    spec = json.loads((run.HERE / "tests.json").read_text())
    if run.sh(["docker", "image", "inspect", image]).returncode != 0:
        run.pull(image)
    if rt == "auto":
        rt = detect_runtime(image)
        if not rt:
            print("::error::Could not find a runtime in the image (no shell, or none of: " + ", ".join(DETECT) +
                  "). Set the 'runtime' input, e.g. python-direct for a distroless Python image.")
            return 2
    if rt not in run.DIRECT and not (run.HERE / "clients" / f"{rt}.sh").exists():
        print(f"::error::Unknown runtime '{rt}'")
        return 2
    run.prepare(work, need={rt})
    try:
        # 1. Known-answer controls: if our setup gives a wrong known answer, nothing about the image is trusted.
        for img, crt, expect in CONTROLS:
            run.pull(img)
            r = one(work, img, crt, "default", spec["variants"]["default"])
            if r["status"] != expect:
                summary(f"### Post-quantum TLS check: test setup problem\n\nControl `{img}` should be `{expect}` but was "
                        f"`{r['status']}`. No result for `{image}` is reported. Please re-run, or open an issue at "
                        "https://github.com/yuvalbloch/pq-tls-readiness/issues")
                print("::error::Known-answer control failed; results not trusted")
                return 2
        # 2. The image itself.
        res = {vid: one(work, image, rt, vid, v) for vid, v in spec["variants"].items()}
        # 3. A fallback is only reported if the runtime's setting is shown to work elsewhere.
        if any(r["status"] == "fallback" for r in res.values()):
            check_id = spec.get("setting_checks", {}).get(rt)
            ref, vid = next(((c, v) for c in spec["clients"] for v in spec["variants"]
                             if check_id == f"client-{run.slug(c['image'])}-{v}"), (None, None))
            ok = False
            if ref:
                run.pull(ref["image"])
                ok = one(work, ref["image"], ref["runtime"], vid, spec["variants"][vid])["status"] == "yes"
            if not ok:
                for r in res.values():
                    if r["status"] == "fallback":
                        r["status"], r["error"] = "untested", "could not confirm that this runtime's group setting works"
    finally:
        run.sh(["docker", "rm", "-f", "pqref"])
        run.sh(["docker", "network", "rm", run.NET])

    if any(r["status"] == "infra_error" for r in res.values()):
        bad = next(r for r in res.values() if r["status"] == "infra_error")
        summary(f"### Post-quantum TLS check: test setup problem\n\n`{image}`: {bad['error']}\n\n```\n{bad['log'][-3000:]}\n```")
        return 2
    d, h, p = res["default"], res["hybrid1024"], res["mlkem1024"]
    info = d.get("version") or ""
    lines = [f"### Post-quantum TLS check: `{image}`", "",
             f"Runtime: {rt} · {info}" + (f" · {d['os']}" if d.get("os") else ""), "",
             "| Test | Result | Negotiated |", "|---|---|---|"]
    for vid in ("default", "hybrid1024", "mlkem1024"):
        r = res[vid]
        lines.append(f"| {NAMES[vid]} | {SYM.get(r['status'], r['status'])} | `{r['group'] or (r['error'] or '')[:80]}` |")
    lines += ["", "Each group was read twice (TLS library and raw handshake bytes) and two known-answer controls passed. "
              "This tests the image's default runtime TLS client, not your application's own TLS settings. "
              "Method: https://github.com/yuvalbloch/pq-tls-readiness/blob/main/docs/methodology.md"]
    summary("\n".join(lines))
    out("default-status", d["status"])
    out("default-group", d["group"] or "")
    out("cnsa-hybrid", h["status"])
    out("cnsa-pure", p["status"])
    if os.environ.get("BADGE_PATH"):
        # A single CI run can't show stability over nights, so the badge always carries the date of this run.
        label = "PQ TLS key exchange"
        today = __import__("datetime").date.today().isoformat()
        if d["status"] in ("pq", "pq_hrr"):
            v = (d["group"] + (" on retry" if d["status"] == "pq_hrr" else "") + f" · {today}", B.GREEN if d["status"] == "pq" else B.LIGHTGREEN)
        elif d["status"] == "classical":
            v = (f"classical ({d['group']}) · {today}", B.RED)
        else:
            v = ("unknown", B.GREY)
        Path(os.environ["BADGE_PATH"]).parent.mkdir(parents=True, exist_ok=True)
        Path(os.environ["BADGE_PATH"]).write_text(B.svg(label, v[0], v[1]))
    passed = {"none": True, "pq": d["status"] in ("pq", "pq_hrr"), "cnsa-hybrid": h["status"] == "yes" or p["status"] == "yes",
              "cnsa": p["status"] == "yes"}[require]
    if not passed:
        print(f"::error::{image} does not meet require={require}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
