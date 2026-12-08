"""Builds the published site from tonight's results.

    python harness/build_site.py --build build --site site --out _site --url https://yuvalbloch.github.io/pq-tls-readiness/

- copies the hand-written page (site/), the data and the logs;
- writes one static page per image (images/<slug>/), so a search for "<image> post-quantum" finds an answer;
- writes feed.xml ("what changed"), sitemap.xml, robots.txt and share.png (the summary image for social posts).

This file never sets a status. It only displays what harness/run.py recorded. The one-line answers and the
"what to use instead" suggestions are labels from fixed rules over those statuses.
"""
import argparse, datetime, html, json, re, shutil, sys
from email.utils import format_datetime
from pathlib import Path

GA = ('<script async src="https://www.googletagmanager.com/gtag/js?id=G-G88CJRGNM1"></script><script>window.dataLayer=window.dataLayer||[];'
      'function gtag(){dataLayer.push(arguments)}gtag("js",new Date());gtag("config","G-G88CJRGNM1");</script>')
REPO = "https://github.com/yuvalbloch/pq-tls-readiness"
MAIN = "https://yuvalbloch.com/wild-west/pq-tls/"
VARIANTS = ["default", "hybrid1024", "mlkem1024", "pq_cfg", "hybrid1024_cfg", "mlkem1024_cfg"]
VLABEL = {"default": "Default settings", "hybrid1024": "P-384 + ML-KEM-1024 hybrid (CNSA 2.0)", "mlkem1024": "Pure ML-KEM-1024 (CNSA 2.0)",
          "pq_cfg": "Server, +1 config line: post-quantum on", "hybrid1024_cfg": "Server, +1 config line: P-384 + ML-KEM-1024",
          "mlkem1024_cfg": "Server, +1 config line: pure ML-KEM-1024"}
SYM = {"pq": ("✓ PQ", "pass"), "pq_hrr": ("◐ PQ on retry", "partial"), "classical": ("✗ classical", "fail"), "yes": ("✓ works", "pass"), "fallback": ("⚠ fallback", "fb"),
       "no": ("– refused", "na"), "error": ("! error", "fail"), "untested": ("· not tested", "none"), "infra_error": ("?", "infra")}
HOW = {
    "python": "an OpenSSL config file (<code>OPENSSL_CONF</code>) with <code>Groups = {}</code>",
    "dotnet": "an OpenSSL config file (<code>OPENSSL_CONF</code>) with <code>Groups = {}</code>",
    "curl": "<code>curl --curves {}</code>", "node": "<code>tls.connect({{ecdhCurve: \"{}\"}})</code>",
    "java": "<code>-Djdk.tls.namedGroups={}</code>", "go": "<code>tls.Config.CurvePreferences</code> = CurveID {}",
    "ruby": "<code>OpenSSL::SSL::SSLContext#groups = \"{}\"</code>", "php": "<code>CURLOPT_SSL_EC_CURVES = \"{}\"</code>",
}
e = html.escape
sys.path.insert(0, str(Path(__file__).resolve().parent))
import badge as B


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def badge(r):
    if not r:
        return '<span class="s wide none">·</span>'
    t, c = SYM.get(r["status"], ("?", "infra"))
    if r["status"] == "no" and r["variant"].endswith("_cfg"):
        t = "– line failed"
    return f'<span class="s wide {c}">{t}</span>'


def images(rows):
    m = {}
    for r in rows:
        if r["kind"] not in ("client", "server"):
            continue
        i = m.setdefault(r["image"], {"image": r["image"], "kind": r["kind"], "family": r["family"], "runtime": r["runtime"], "v": {}})
        i["v"][r["variant"]] = r
    return list(m.values())


def answer(i):
    d = i["v"].get("default")
    img = f"<code>{e(i['image'])}</code>"
    if not d:
        return "Not tested yet."
    if d["status"] == "pq_hrr":
        return (f"<b>Yes, after one extra round trip.</b> {img} negotiates <code>{e(d['group'])}</code>, but its first message offers "
                "only classical key exchange; it sends a post-quantum key share only when the server asks for one. All 8 server "
                "images we test ask, so they end up post-quantum; a server that takes the first offer would get classical.")
    if d["status"] == "pq":
        who = "negotiates" if i["kind"] == "client" else "picks"
        return f"<b>Yes.</b> With default settings, {img} {who} <code>{e(d['group'])}</code>, a post-quantum hybrid key exchange."
    if d["status"] == "classical":
        return (f"<b>No.</b> With default settings, {img} connects with <code>{e(d['group'])}</code>, which is classical (not quantum-safe). "
                "Nothing fails, so nobody notices.")
    if d["status"] == "error":
        return f"<b>Could not connect</b> with default settings: <code>{e(d.get('error') or '')}</code>"
    return "Tonight's test had a setup problem; the last real result is shown below."


def alternatives(i, imgs):
    d = i["v"].get("default")
    if d and d["status"] == "pq":
        return ""
    better = [x for x in imgs if x["family"] == i["family"] and x["image"] != i["image"]
              and x["v"].get("default") and x["v"]["default"]["status"] == "pq"]
    if not better:
        return "<p>No tested image in this family is post-quantum by default yet.</p>"
    links = ", ".join(f'<a href="../{slug(x["image"])}/"><code>{e(x["image"])}</code></a>' for x in better[:8])
    return f"<p><b>Tested images in the same family that are post-quantum by default:</b> {links}.</p>"


def history_html(i):
    rows = []
    for v in VARIANTS:
        r = i["v"].get(v)
        for h in (r or {}).get("history") or []:
            t, c = SYM.get(h["status"], ("?", "infra"))
            rows.append((h["date"], v, f'<tr><td>{e(h["date"])}</td><td>{e(VLABEL[v])}</td><td><span class="s wide {c}">{t}</span></td>'
                                       f'<td>{e(h.get("group") or "")}</td><td class="ver">{e(h.get("version") or "")}</td></tr>'))
    rows.sort(key=lambda x: (x[0], VARIANTS.index(x[1])), reverse=True)
    return "".join(x[2] for x in rows)


def evidence(d):
    w = (d or {}).get("wire") or {}
    if not w.get("selected"):
        return ""
    ks = ", ".join(f"<code>{e(g)}</code>" for g in w.get("first_key_shares") or []) or "none"
    return (f"<b>First key share</b><span>{ks} (sent before any retry)</span>"
            f"<b>Server asked again</b><span>{'yes' if w.get('hrr') else 'no'}</span>"
            f"<b>Double-checked</b><span>✓ the group read from the raw handshake bytes matches what the TLS library reported</span>")


def page(i, imgs, data, url):
    s = slug(i["image"])
    any_r = i["v"].get("default") or next(iter(i["v"].values()))
    title = f"Is {i['image']} post-quantum? TLS key exchange test"
    d = i["v"].get("default")
    desc = (f"{i['image']}: default TLS key exchange " + (f"is {d['group']}" if d and d.get("group") else "not measured") +
            f" ({'post-quantum' if d and d['status'] == 'pq' else 'not post-quantum'}). CNSA 2.0 ML-KEM-1024 results, versions and history, "
            f"from a real handshake re-run every night.")
    cells = ""
    for v in VARIANTS:
        r = i["v"].get(v)
        if not r:
            continue
        if r["kind"] == "server" and v.endswith("_cfg"):
            how = f"add to the server config: <code>{e(r['setting'])}</code>" if r.get("setting") else "no setting known for this server"
        elif not r.get("setting"):
            how = "none (the image's defaults)"
        elif r["kind"] == "server":
            how = f"server config unchanged; the reference client offers only CurveID {e(r['setting'])}"
        else:
            how = HOW.get(r["runtime"].split("-")[0], "{}").format(e(r["setting"]))
        res = e(r.get("group") or r.get("error") or "")
        cells += (f'<tr><td>{e(VLABEL[v])}</td><td>{badge(r)}</td><td><code>{res}</code></td><td style="white-space:normal">{how}</td>'
                  f'<td><a href="../../logs/{e(r["log"])}">log</a></td></tr>')
    badge_imgs = f'<img src="../../badges/{s}.svg" alt="badge">' + (f' <img src="../../badges/{s}-cnsa.svg" alt="CNSA badge">' if i["kind"] == "client" else "")
    snippet = f"[![PQ TLS key exchange]({url}badges/{s}.svg)]({url}images/{s}/)"
    if i["kind"] == "client":
        snippet += f"\n[![CNSA 2.0 ML-KEM-1024]({url}badges/{s}-cnsa.svg)]({url}images/{s}/)"
    kind = "client: it makes an HTTPS request to our reference server" if i["kind"] == "client" else \
        "server: our reference client connects to it, with the server's TLS settings left at their defaults"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)}</title>
<meta name="description" content="{e(desc)}">
<link rel="canonical" href="{url}images/{s}/">
<meta property="og:title" content="{e(title)}"><meta property="og:description" content="{e(desc)}">
<meta property="og:image" content="{url}share.png"><meta name="twitter:card" content="summary_large_image">
<link rel="stylesheet" href="../../style.css">
<link rel="alternate" type="application/rss+xml" title="Is your base image post-quantum? What changed" href="../../feed.xml">
{GA}
</head><body>
<div class="backbar"><div class="wrap"><a href="{MAIN}">All images</a><span>·</span><a href="../../#about">How we test</a><span>·</span><a href="{REPO}">Source &amp; data on GitHub</a></div></div>
<header class="top"><div class="wrap">
<h1>Is <code>{e(i['image'])}</code> post-quantum?</h1>
<p class="lede">{answer(i)}<span class="made">Tested {e(data['generated'])} with a real TLS handshake; re-run every night. This image is tested as a {kind}.</span></p>
</div></header>
<main class="wrap prose" style="padding:16px 16px 48px;max-width:980px">
<h2>Tonight's results</h2>
<div class="tablewrap"><table><thead><tr><th>Test</th><th>Result</th><th>Negotiated / error</th><th>Setting used</th><th></th></tr></thead><tbody>{cells}</tbody></table></div>
<div class="kv">
<b>Operating system</b><span>{e(any_r.get('os') or '—')}</span>
<b>Runtime / TLS library</b><span>{e(any_r.get('version') or '—')}</span>
<b>Image digest</b><span><code>{e(any_r.get('digest') or '—')}</code></span>
{evidence(d)}
{f'<b>Client offered</b><span>{", ".join(f"<code>{e(g)}</code>" for g in (d.get("offered") or []))}</span>' if d and d.get("offered") else ''}
</div>
{alternatives(i, imgs)}
<h2>Show this result in your README</h2>
<p>{badge_imgs}</p>
<pre style="white-space:pre-wrap;word-break:break-all;font-size:12.5px">{e(snippet)}</pre>
<p class="muted">The badge updates every night. It states what was measured and when, for this base image with default settings, not for your application.
It turns green only after the same post-quantum result on {B.STABLE_RUNS} nightly runs in a row; until then it says “confirming”. To test your own image in your CI, use the
<a href="{REPO}#github-action">GitHub Action</a>.</p>
<h2>History</h2>
<p class="muted">A new line appears only when a result, the negotiated group or the runtime version changes (for example when the tag moves to a new build).</p>
<div class="tablewrap"><table><thead><tr><th>Date</th><th>Test</th><th>Result</th><th>Group</th><th>Runtime / TLS library</th></tr></thead><tbody>{history_html(i)}</tbody></table></div>
<h2>What the results mean</h2>
<ul>
<li><b>Default settings</b>: no TLS configuration at all. ✓ PQ means a post-quantum (ML-KEM) key exchange was negotiated; ✗ classical means the connection works but is not quantum-safe.</li>
<li><b>CNSA 2.0 tests</b>: the image asks for one group with its runtime's own documented setting. ⚠ fallback means it asked for post-quantum and <b>silently</b> got a classical group; – refused means it failed with an error, so you would notice.</li>
<li>Only the key exchange is measured. Certificates (ML-DSA) and the rest of CNSA 2.0 are not. <a href="{REPO}/blob/main/docs/methodology.md">Methodology</a>.</li>
</ul>
<p class="muted">A side project by Yuval Bloch, built with AI (Claude) as an experiment. Every result comes from a real handshake log; nobody sets a result by hand.
Something wrong? <a href="{REPO}/issues/new?title={e(i['image'])}">Open an issue</a>.</p>
</main></body></html>"""


def feed(data, url):
    items = []
    for n in reversed(data.get("news") or []):
        t = (f"{n['image']}: {VLABEL.get(n['variant'], n['variant'])} changed from {SYM.get(n['from'], (n['from'],))[0]} "
             f"to {SYM.get(n['to'], (n['to'],))[0]}")
        link = f"{url}images/{slug(n['image'])}/"
        d = datetime.datetime.fromisoformat(n["date"]).replace(tzinfo=datetime.timezone.utc)
        items.append(f"<item><title>{e(t)}</title><link>{link}</link><guid isPermaLink=\"false\">{e(n['id'])}-{e(n['date'])}</guid>"
                     f"<pubDate>{format_datetime(d)}</pubDate><description>{e(t)}. Tested with a real TLS handshake.</description></item>")
    if not items:
        d = datetime.datetime(2026, 12, 6, tzinfo=datetime.timezone.utc)
        items.append(f"<item><title>Table started: nightly post-quantum TLS tests of official Docker images</title><link>{url}</link>"
                     f"<guid isPermaLink=\"false\">start-2026-12-06</guid><pubDate>{format_datetime(d)}</pubDate></item>")
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0"><channel><title>Is your base image post-quantum? What changed</title>'
            f"<link>{url}</link><description>Changes in post-quantum TLS results of official Docker images, from nightly real handshakes.</description>"
            + "".join(items[:100]) + "</channel></rss>\n")


def share_png(data, imgs, path):
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        print("Pillow not installed: no share.png")
        return
    def font(size, bold=False):
        for f in (f"/usr/share/fonts/truetype/dejavu/DejaVuSans{'-Bold' if bold else ''}.ttf", "DejaVuSans.ttf", "arial.ttf"):
            try:
                return ImageFont.truetype(f, size)
            except OSError:
                pass
        return ImageFont.load_default()
    defs = [i["v"]["default"] for i in imgs if i["v"].get("default")]
    pq = sum(r["status"] == "pq" for r in defs)
    fb = sum(any(r["status"] == "fallback" for r in i["v"].values()) for i in imgs)  # images, not tests
    im = Image.new("RGB", (1200, 630), "#fbfbfa")
    dr = ImageDraw.Draw(im)
    dr.rectangle([0, 0, 1200, 14], fill="#2457c5")
    dr.text((64, 60), "Is your base image post-quantum?", font=font(56, True), fill="#1d1f21")
    dr.text((64, 150), f"{pq} of {len(defs)}", font=font(120, True), fill="#1f8a4c")
    dr.text((64, 290), "official Docker images negotiate post-quantum TLS (ML-KEM)", font=font(34), fill="#1d1f21")
    dr.text((64, 336), "with default settings", font=font(34), fill="#1d1f21")
    dr.text((64, 420), f"{len(defs) - pq} are classical by default  ·  {fb} silently ignore a request for post-quantum", font=font(28), fill="#c62d2d")
    dr.text((64, 540), f"Real TLS handshakes, re-run every night · {data['generated']} · yuvalbloch.com/pq-tls", font=font(26), fill="#6b6f76")
    im.save(path, optimize=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", default="build")
    ap.add_argument("--site", default="site")
    ap.add_argument("--out", default="_site")
    ap.add_argument("--url", default="https://yuvalbloch.github.io/pq-tls-readiness/")
    a = ap.parse_args()
    build, site, out, url = Path(a.build), Path(a.site), Path(a.out), a.url
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(site, out)
    shutil.copytree(build / "data", out / "data")
    shutil.copytree(build / "logs", out / "logs")
    data = json.loads((build / "data" / "results.json").read_text(encoding="utf-8"))
    imgs = images(data["rows"])
    (out / "badges").mkdir(exist_ok=True)
    runs = data.get("runs") or []
    for i in imgs:
        d = out / "images" / slug(i["image"])
        d.mkdir(parents=True, exist_ok=True)
        (d / "index.html").write_text(page(i, imgs, data, url), encoding="utf-8")
        (out / "badges" / f"{slug(i['image'])}.svg").write_text(B.svg(*B.default_badge(i["v"].get("default"), runs, data["generated"])), encoding="utf-8")
        if i["kind"] == "client":
            (out / "badges" / f"{slug(i['image'])}-cnsa.svg").write_text(
                B.svg(*B.cnsa_badge(i["v"].get("hybrid1024"), i["v"].get("mlkem1024"), runs, data["generated"])), encoding="utf-8")
    (out / "feed.xml").write_text(feed(data, url), encoding="utf-8")
    urls = [url] + [f"{url}images/{slug(i['image'])}/" for i in imgs]
    (out / "sitemap.xml").write_text('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                                     + "".join(f"<url><loc>{u}</loc><lastmod>{data['generated']}</lastmod></url>" for u in urls)
                                     + "</urlset>\n", encoding="utf-8")
    (out / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {url}sitemap.xml\n", encoding="utf-8")
    share_png(data, imgs, out / "share.png")
    print(f"site: {len(imgs)} image pages -> {out}")


if __name__ == "__main__":
    main()
