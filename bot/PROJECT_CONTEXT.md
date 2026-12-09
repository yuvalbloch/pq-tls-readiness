# Project context for the issue bot

This file is read by `bot/issue_bot.py` and given to Claude as background. It is public (it is in the repository).

## What this project is

"Is your base image post-quantum?": a public table, re-run every night on GitHub Actions, of whether popular
official Docker images negotiate post-quantum TLS (ML-KEM) by default, can do the CNSA 2.0 groups
(SecP384r1MLKEM1024 hybrid, pure MLKEM1024), and where a request for post-quantum silently falls back to classical.
Site: https://yuvalbloch.github.io/pq-tls-readiness/

## The rule that can't bend

Every status in the table comes from a real handshake log. `classify()` in `harness/run.py` is the only place a status
is set, and `harness/wire.py` re-reads the raw handshake bytes to double-check it. Known-answer "controls" freeze the
night if any of them gives the wrong answer. Trap texts and Dockerfile-check advice are labels from fixed rules, never
statuses. Any change to how a status is measured, classified, verified or shown as a badge is NEVER an easy fix: it
needs the owner's approval.

## Layout

- `harness/probe/` Go reference TLS server/client; `harness/clients/` one script per runtime; `harness/servers/` server
  configs; `harness/tests.json` the list of images and variants; `harness/run.py` runner, classify, history, export;
  `harness/wire.py` reads raw handshake bytes; `harness/check_image.py` and `action.yml` the GitHub Action;
  `harness/badge.py` badges; `harness/build_site.py` builds pages, feed, sitemap, share image.
- `site/` the web page (`app.js` builds the whole page; it can be embedded with `window.PQTLS = {base, back}`),
  `style.css`, `index.html`.
- `docs/methodology.md` how tests work; `docs/confirmations/` signed-off confirmation reports (never edit).
- `.github/workflows/` nightly run, Action self-test, confirmation run, and this issue bot.

## What counts as an easy fix (the bot may fix it on its own and open a pull request)

Only all of these together:
- A clear bug or mistake whose cause can be found in the code or text, not a request for something new.
- The fix touches only: `site/` (page, styles, wording), `README.md`, `docs/methodology.md` (wording, typos, broken
  links) or `harness/build_site.py` (how pages are built, not what the results are).
- Small: at most 3 files and about 60 changed lines.
- It does not change any status, measurement, verification, badge rule, image list, or the GitHub Action.

Everything else (bigger bugs, new images or runtimes, new features, measurement questions) gets a written plan that
the owner approves first.
