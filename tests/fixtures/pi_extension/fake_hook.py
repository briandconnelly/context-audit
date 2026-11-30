"""A stand-in for context_audit/hook.py: logs each event and answers as configured.

Usage: fake_hook.py <directory> [launcher arguments...]. <directory>/responses.json maps a
hook_event_name to {"stdout": str, "stderr": str, "exit": int, "sleep": float}, or to
{"by_id": {tool_use_id: answer}} to answer each tool call id differently. Each event goes to
<directory>/events.jsonl with the times the child started and finished, so a test can count
children alive at once; started.jsonl gets each child's pid and launcher arguments as soon
as it starts."""

import json
import os
import sys
import time
from pathlib import Path

directory = Path(sys.argv[1])
started = time.time()
with (directory / "started.jsonl").open("a") as log:
    log.write(json.dumps({"pid": os.getpid(), "args": sys.argv[2:]}) + "\n")
raw = sys.stdin.read()
try:
    name = json.loads(raw).get("hook_event_name")
except ValueError:
    name = None
answer = json.loads((directory / "responses.json").read_text()).get(name, {})
if "by_id" in answer:
    answer = answer["by_id"].get(json.loads(raw).get("tool_use_id"), {})
time.sleep(answer.get("sleep", 0))
with (directory / "events.jsonl").open("a") as log:
    log.write(json.dumps({"start": started, "end": time.time(), "stdin": raw}) + "\n")
sys.stderr.write(answer.get("stderr", ""))
sys.stdout.write(answer.get("stdout", ""))
sys.stdout.flush()
sys.exit(answer.get("exit", 0))
