"""Seeded property checks of list-result ingestion (issue #4 and PR #7).

They hold for every input shape, so a change that silently skips, duplicates or
reorders text fails here instead of waiting for a reviewer to find the shape.
"""

import json
import random

from context_audit.ingest import from_hook_event

TOOL = "mcp__probe__echo_text"
SEED = 7


def post(response) -> dict:
    return {
        "hook_event_name": "PostToolUse",
        "tool_name": TOOL,
        "tool_use_id": "toolu_1",
        "mcp_server": {"name": "probe"},
        "tool_response": response,
    }


class _Gen:
    def __init__(self, seed: int) -> None:
        self.rnd = random.Random(seed)
        self.n = 0

    def s(self) -> str:
        self.n += 1
        return f"s{self.n}"

    def untyped(self, depth: int = 0) -> object:
        """Nested lists, objects and scalars with no MCP content block anywhere."""
        k = self.rnd.randrange(4 if depth > 4 else 9)
        if k == 0:
            return self.s()
        if k == 1:
            return self.rnd.choice([None, 1, 2.5, True])
        if k == 2:
            return {"text": self.s()}
        if k == 3:
            return {"resource": {"text": self.s()}, "text": self.rnd.choice(["", self.s(), None])}
        if k in (4, 5):
            return [self.untyped(depth + 1) for _ in range(self.rnd.randrange(4))]
        if k == 6:
            return {"content": [self.untyped(depth + 1) for _ in range(self.rnd.randrange(3))]}
        return {f"k{i}": self.untyped(depth + 1) for i in range(self.rnd.randrange(4))}

    def flat_block(self) -> dict:
        """A well-formed MCP content block whose text is plain (not JSON)."""
        k = self.rnd.randrange(5)
        if k == 0:
            return {"type": "text", "text": self.s()}
        if k == 1:
            return {"type": "image", "data": "xx", "mimeType": "image/png"}
        if k == 2:
            return {"type": "resource", "resource": {"uri": "u://x", "text": self.s()}}
        if k == 3:
            return {"type": "text", "text": ""}
        return {"type": "resource", "resource": {"uri": "u://x", "blob": "xx"}}


def _strings(x: object):
    if isinstance(x, str):
        yield x
    elif isinstance(x, list):
        for v in x:
            yield from _strings(v)
    elif isinstance(x, dict):
        for v in x.values():
            yield from _strings(v)


def test_complete_untyped_results_read_every_string_exactly_once():
    g = _Gen(SEED)
    for _ in range(3_000):
        response = [g.untyped() for _ in range(g.rnd.randrange(5))]
        r = from_hook_event(post(response))
        if r.outcome != "complete":
            continue
        want = sorted(x for x in _strings(response) if x)
        got = sorted(f.text for f in r.fields if f.text)
        assert got == want, json.dumps(response)


def test_list_wrapping_never_changes_what_is_read():
    g = _Gen(SEED + 1)
    key = lambda r: [(f.source_id, f.block, f.text) for f in r.fields]  # noqa: E731
    for _ in range(1_000):
        response = [g.untyped() for _ in range(g.rnd.randrange(5))]
        plain = from_hook_event(post(response))
        wrapped = from_hook_event(post([response]))
        if (plain.outcome, wrapped.outcome) == ("complete", "complete"):
            assert key(wrapped) == key(plain), json.dumps(response)


def test_well_formed_flat_blocks_read_as_before():
    # The pre-#4 reading of flat MCP blocks: each block's `text`, else `resource.text`,
    # as one field of the tool's source at the block's index. Finding IDs depend on it.
    g = _Gen(SEED + 2)
    for _ in range(2_000):
        blocks = [g.flat_block() for _ in range(g.rnd.randrange(7))]
        want = []
        for i, b in enumerate(blocks):
            if isinstance(b.get("text"), str):
                want.append((f"content[{i}].text", b["text"], i))
            elif isinstance(b.get("resource", {}).get("text"), str):
                want.append((f"content[{i}].resource.text", b["resource"]["text"], i))
        r = from_hook_event(post(blocks))
        assert r.outcome == "complete"
        assert {f.source_id for f in r.fields} <= {from_hook_event(post("x")).fields[0].source_id}
        assert [(f.locator, f.text, f.block) for f in r.fields] == want, json.dumps(blocks)
