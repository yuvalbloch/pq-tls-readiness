"""Offline checks of the issue bot's safety rules (no API calls). Run: python bot/test_issue_bot.py"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import issue_bot as b  # noqa: E402

# Paths: easy mode is an allow-list; approved mode blocks the workflows, the bot itself and git internals.
assert b.allowed(b.norm("site/app.js"), "easy")
assert b.allowed(b.norm("README.md"), "easy")
assert b.allowed(b.norm("harness/build_site.py"), "easy")
for p in ["harness/run.py", "harness/wire.py", "harness/tests.json", "action.yml", ".github/workflows/nightly.yml",
          "bot/issue_bot.py", "docs/confirmations/x.md", "READMEx.md", "site2/x"]:
    assert not b.allowed(b.norm(p), "easy"), p
assert b.allowed(b.norm("harness/run.py"), "approved")
for p in [".github/workflows/nightly.yml", "bot/issue_bot.py", ".git/config", "../outside.txt", "site/../../x",
          "docs/confirmations/2026-12-08-first-offer.md"]:
    assert not b.allowed(b.norm(p), "approved"), p
assert b.norm("site/../.git/config") is None

# Diff limits.
assert b.check_diff([], "easy") == ["no files were changed"]
assert any("outside" in x for x in b.check_diff([("harness/run.py", 2)], "easy"))
assert any("lines changed" in x for x in b.check_diff([("site/style.css", 61)], "easy"))
assert any("files changed" in x for x in b.check_diff([("site/a", 1), ("site/b", 1), ("site/c", 1), ("README.md", 1)], "easy"))
assert b.check_diff([("site/style.css", 10)], "easy") == []

# Tool schemas build, and refused writes never touch the disk.
state = {}
tools = b.read_tools() + b.write_tools("easy", state) + [b.triage_tool(state)]
for t in tools:
    json.dumps(t.to_dict())
schema = b.triage_tool({}).to_dict()["input_schema"]
assert schema["properties"]["category"]["enum"] == ["easy_bug", "bigger_bug", "feature", "question", "not_actionable"], schema
write = [t for t in tools if t.name == "write_file"][0]
assert write.call({"path": "harness/run.py", "content": "x"}).startswith("refused")
assert write.call({"path": "../evil.txt", "content": "x"}).startswith("refused")
read = [t for t in tools if t.name == "read_file"][0]
assert read.call({"path": "../../../Windows/win.ini"}).startswith("error")
assert "classify" in [t for t in tools if t.name == "search"][0].call({"text": "def classify", "prefix": "harness/"})
print("all issue-bot checks passed")
