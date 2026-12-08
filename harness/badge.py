"""Small flat SVG badges (shields.io look), and the fixed rules that turn tested results into a badge.

A badge states a measurement with its date ("X25519MLKEM768 · 2026-12-08"), never a verdict like "quantum-safe".
Rules (agreed with the owner before building):
- green only when the result is post-quantum AND it has been the same for at least STABLE_RUNS nightly runs;
- "PQ on retry" is green with a note in the text;
- anything uncertain (new result, setup problem, no data) is grey; classical is red.
"""
from html import escape

STABLE_RUNS = 3
GREEN, LIGHTGREEN, RED, GREY, ORANGE, YELLOW = "#2e7d32", "#5b9a2e", "#c62d2d", "#8b8f96", "#b06a00", "#9a7d00"


def _w(text):
    # Approximate width of Verdana 11px text, as shields.io does it.
    wide = sum(1 for c in text if c in "MW@%mw")
    narrow = sum(1 for c in text if c in "ilI.,:;|!'·()[] ")
    return int(6.6 * (len(text) - wide - narrow) + 9.5 * wide + 3.6 * narrow) + 10


def svg(label, value, color):
    lw, vw = _w(label), _w(value)
    t = f"{label}: {value}"
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{lw + vw}" height="20" role="img" aria-label="{escape(t)}">'
            f'<title>{escape(t)}</title><linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/>'
            f'<stop offset="1" stop-opacity=".1"/></linearGradient><clipPath id="r"><rect width="{lw + vw}" height="20" rx="3" fill="#fff"/></clipPath>'
            f'<g clip-path="url(#r)"><rect width="{lw}" height="20" fill="#555"/><rect x="{lw}" width="{vw}" height="20" fill="{color}"/>'
            f'<rect width="{lw + vw}" height="20" fill="url(#s)"/></g>'
            f'<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
            f'<text x="{lw / 2:.1f}" y="15" fill="#010101" fill-opacity=".3">{escape(label)}</text><text x="{lw / 2:.1f}" y="14">{escape(label)}</text>'
            f'<text x="{lw + vw / 2:.1f}" y="15" fill="#010101" fill-opacity=".3">{escape(value)}</text><text x="{lw + vw / 2:.1f}" y="14">{escape(value)}</text>'
            f'</g></svg>')


def stable_runs(row, runs):
    """How many recorded nightly runs have shown this same result (runs since the result last changed)."""
    since = row.get("since")
    return sum(1 for d in runs if since and d >= since) if runs else 0


def default_badge(row, runs, date):
    """(label, value, color) for the 'default settings' badge of one image."""
    label = "PQ TLS key exchange"
    if not row or row.get("stale") or row["status"] in ("infra_error", "error", "untested"):
        return label, "unknown", GREY
    n = stable_runs(row, runs)
    if row["status"] == "classical":
        return label, f"classical ({row['group']}) · {date}", RED
    if row["status"] in ("pq", "pq_hrr"):
        note = " on retry" if row["status"] == "pq_hrr" else ""
        if n < STABLE_RUNS:
            return label, f"{row['group']}{note} · confirming {n}/{STABLE_RUNS}", GREY
        return label, f"{row['group']}{note} · {date}", GREEN if not note else LIGHTGREEN
    return label, "unknown", GREY


def cnsa_badge(hyb, pure, runs, date):
    """(label, value, color) for the CNSA 2.0 badge: pure ML-KEM-1024, else the hybrid, else no."""
    label = "CNSA 2.0 ML-KEM-1024"
    rows = [r for r in (pure, hyb) if r]
    if not rows or any(r.get("stale") or r["status"] in ("infra_error", "untested") for r in rows):
        return label, "unknown", GREY
    if any(r["status"] == "fallback" for r in rows):
        return label, f"silent fallback · {date}", RED
    if pure and pure["status"] == "yes":
        r, text = pure, "pure + hybrid" if hyb and hyb["status"] == "yes" else "pure"
    elif hyb and hyb["status"] == "yes":
        r, text = hyb, "hybrid only"
    else:
        return label, f"not supported · {date}", ORANGE
    n = stable_runs(r, runs)
    if n < STABLE_RUNS:
        return label, f"{text} · confirming {n}/{STABLE_RUNS}", GREY
    # Strict CNSA 2.0 means pure ML-KEM-1024; a hybrid-only result is shown in yellow, not green.
    return label, f"{text} · {date}", GREEN if text != "hybrid only" else YELLOW
