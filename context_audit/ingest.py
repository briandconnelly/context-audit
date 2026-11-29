"""Turn the JSON a coding agent hook receives into the `Field`s that `scan_fields` scans.

Shapes follow the probe (docs/research/2026-11-22-probe-observations.md): a result is a
list of content blocks or, with `structuredContent`, a string of JSON; a failure carries a
top-level `error` string. Text that parses as a JSON object or array is expanded into one
field per string value, so a directive inside JSON is read as prose, not as a quotation.
Keys are not scanned, and never copied: an object member is located by its ordinal
(`$.#0`), so no key reaches a locator, the event log, or hook output. Nesting past
`Budget.max_depth` and fields past `Budget.max_fields` are dropped and reported as
`partial`; the walk is lazy and stops at its node cap.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from dataclasses import dataclass

from context_audit.scan import Budget
from context_audit.text import Field

PREVIEW_LIMIT = 2_000  # characters the model is shown of a large result, per the probe

_Item = tuple[object, str, int, tuple[str, int] | None]


@dataclass(frozen=True)
class Ingested:
    fields: list[Field]
    outcome: str  # "complete" | "partial" | "not_scanned"
    reason: str  # "", "depth", "field-budget", "undecodable"
    tool: str
    tool_use_id: str
    oversized: bool  # total text over PREVIEW_LIMIT


def source_id_for(tool: str, server: str | None) -> str:
    """A stable ID for a tool's results; names are not secret, so a plain hash suffices."""
    key = f"{server or ''}\x00{tool}".encode("utf-8", "surrogatepass")
    return "src-" + hashlib.sha256(key).hexdigest()[:8]


class _Collector:
    def __init__(self, source_id: str, surface: str, budget: Budget) -> None:
        self.source_id = source_id
        self.surface = surface
        self.budget = budget
        self.fields: list[Field] = []
        self.reason = ""
        self.chars = 0
        self.leaves = 0
        self.visited = 0  # JSON nodes walked, across every text of the result

    def full(self) -> bool:
        if len(self.fields) >= self.budget.max_fields:
            self.reason = self.reason or "field-budget"
            return True
        return False

    def add(self, source_id: str, locator: str, text: str, block: int) -> None:
        if not self.full():
            self.fields.append(Field(source_id, self.surface, locator, text, block))

    def text(self, locator: str, text: str, block: int, json_prefix: str, source: str = "") -> None:
        """One text: expanded into its string leaves when it is a JSON object or array,
        each located by `json_prefix` followed by its JSON path. Text the parser cannot
        nest into is kept as one plain field, so a deep sibling cannot hide it."""
        self.chars += len(text)
        parsed = self._parse(text)
        if parsed is _UNPARSEABLE:
            self.reason = self.reason or "depth"
            self.add(source or self.source_id, locator, text, block)
        elif isinstance(parsed, (dict, list)):
            self._walk(parsed, json_prefix, block)
        else:
            self.add(source or self.source_id, locator, text, block)

    def _parse(self, text: str) -> object:
        stripped = text.lstrip("\ufeff \t\r\n")
        if not stripped.startswith(("{", "[")) or len(text) > self.budget.max_bytes * 4:
            return None
        try:
            return json.loads(stripped)
        except RecursionError:
            return _UNPARSEABLE
        except ValueError:
            return None

    def _new_source(self) -> str:
        self.leaves += 1
        return f"{self.source_id}.j{self.leaves}"

    def _children(
        self, node: dict | list, path: str, depth: int, skip: frozenset[str] = frozenset()
    ) -> Iterator[_Item]:
        """A container's children, made one at a time. A string leaf carries its
        (source_id, block): values of different object members are separate sources;
        consecutive strings of one array share a source with consecutive blocks, so they
        join like sibling text blocks."""
        if isinstance(node, dict):
            for i, v in enumerate(node.values()):
                here = f"{path}.#{i}"
                if here not in skip:  # skipped: read already, as the block's text
                    yield v, here, depth + 1, None
            return
        run: str | None = None
        run_block = 0
        for i, v in enumerate(node):
            here = None
            if isinstance(v, str):
                if run is None:
                    run, run_block = self._new_source(), 0
                else:
                    run_block += 1
                here = (run, run_block)
            else:
                run = None
            yield v, f"{path}[{i}]", depth + 1, here

    def _walk(
        self,
        root: object,
        prefix: str,
        block: int,
        depth: int = 1,
        count: bool = False,
        skip: frozenset[str] = frozenset(),
        root_charged: bool = False,
    ) -> None:
        """`depth` is the root's depth (its enclosing containers plus one); `count`
        adds each string leaf to `chars`, for callers that do not size the root;
        `skip` names member paths read already; `root_charged` says the caller has
        charged the root to the node budget."""
        # Iterative, depth-first in document order; depth counts enclosing containers.
        stack: list[Iterator[_Item]] = [iter([(root, "$", depth, None)])]
        node_cap = self.budget.max_fields * 10
        while stack:
            item = next(stack[-1], None)
            if item is None:
                stack.pop()
                continue
            node, path, depth, where = item
            if root_charged and path == "$":
                pass
            else:
                self.visited += 1
            if self.visited > node_cap:
                self.reason = self.reason or "field-budget"
                return
            if isinstance(node, str):
                if self.full():
                    return
                sid, blk = where or (self._new_source(), block)
                if count:
                    self.chars += len(node)
                self.add(sid, prefix + path, node, blk)
            elif isinstance(node, (dict, list)):
                if depth > self.budget.max_depth:
                    self.reason = self.reason or "depth"
                    continue
                stack.append(self._children(node, path, depth, skip))


_UNPARSEABLE = object()
_DEFAULT_BUDGET = Budget()


# MCP content block types, whose `text` and `resource.text` are read. Any other object
# is walked whole.
_BLOCK_TYPES = frozenset({"text", "image", "audio", "resource", "resource_link"})


def _ordinal(d: dict, key: str) -> int:
    return next(i for i, k in enumerate(d) if k == key)


def _is_block(block: dict) -> bool:
    kind = block.get("type")
    return isinstance(kind, str) and kind in _BLOCK_TYPES


def _content(c: _Collector, blocks: list) -> None:
    # Nested lists are unwrapped, so their blocks are read as content blocks in order
    # rather than skipped; extra wrapping cannot hide text (issue #4).
    stack: list[tuple[Iterator[tuple[int, object]], str, int]] = [
        (iter(enumerate(blocks)), "content", 1)
    ]
    node_cap = c.budget.max_fields * 10
    n = 0
    later: list[tuple] = []
    while stack:
        top, path, depth = stack[-1]
        item = next(top, None)
        if item is None:
            stack.pop()
            continue
        if c.full():
            break
        i, block = item
        walked = isinstance(block, dict) and not _is_block(block)
        if (depth > 1 or isinstance(block, list)) and not walked:
            # Only wrapping costs node budget; flat blocks are read as before, and a
            # walked object's root is charged below.
            c.visited += 1
            if c.visited > node_cap:
                c.reason = c.reason or "field-budget"
                break
        here = f"{path}[{i}]"
        if isinstance(block, list):
            if depth >= c.budget.max_depth:
                c.reason = c.reason or "depth"
            else:
                stack.append((iter(enumerate(block)), here, depth + 1))
            continue
        b, n = n, n + 1
        if isinstance(block, str):
            c.text(here, block, b, here)
        elif isinstance(block, dict):
            # Typed or not, `text`, else `resource.text`, is read as the text block: JSON
            # in it is expanded and it joins with its sibling blocks.
            text = block.get("text")
            has_text = isinstance(text, str)
            resource = block.get("resource")
            inner = resource.get("text") if isinstance(resource, dict) else None
            skip: set[str] = set()
            if has_text:
                c.text(f"{here}.text", text, b, f"{here}.text")
                skip.add(f"$.#{_ordinal(block, 'text')}")
            if isinstance(inner, str) and isinstance(resource, dict):
                skip.add(f"$.#{_ordinal(block, 'resource')}.#{_ordinal(resource, 'text')}")
                locator = f"{here}.resource.text"
                if not has_text:
                    c.text(locator, inner, b, locator)
                elif inner:
                    # Read independently of the outer text, so it cannot shadow this.
                    later.append((locator, inner))
            if walked:
                # Not a content block: its other members are walked like a dict response,
                # so wrapping cannot turn their string values into a silent skip. The
                # root is charged now, so the queue stays within the node budget.
                c.visited += 1
                if c.visited > node_cap:
                    c.reason = c.reason or "field-budget"
                    break
                later.append((block, here, b, depth + 1, frozenset(skip)))
    # Second readings of a block come after all blocks, so they never sit between two
    # sibling text blocks and break the directive context carried from one to the next.
    for item in later:
        if c.full() or c.reason == "field-budget":
            break
        if len(item) == 2:
            # A body of its own: independent of the blocks, like a walked member.
            locator, inner = item
            c.text(locator, inner, 0, locator, source=c._new_source())
        else:
            block, here, b, d, skip_paths = item
            c._walk(block, here, b, d, count=True, skip=skip_paths, root_charged=True)


def from_hook_event(event: dict, budget: Budget = _DEFAULT_BUDGET) -> Ingested:
    if not isinstance(event, dict):
        return Ingested([], "not_scanned", "undecodable", "", "", False)
    tool = event.get("tool_name")
    tool = tool if isinstance(tool, str) else ""
    use_id = event.get("tool_use_id")
    use_id = use_id if isinstance(use_id, str) else ""
    server = event.get("mcp_server")
    name = server.get("name") if isinstance(server, dict) else None
    source_id = source_id_for(tool, name if isinstance(name, str) else None)

    def undecodable() -> Ingested:
        return Ingested([], "not_scanned", "undecodable", tool, use_id, False)

    kind = event.get("hook_event_name")
    if kind == "PostToolUseFailure":
        error = event.get("error")
        if not isinstance(error, str):
            return undecodable()
        c = _Collector(source_id, "tool_error", budget)
        c.add(source_id, "error", error, 0)
        c.chars = len(error)
    elif kind == "PostToolUse":
        response = event.get("tool_response")
        c = _Collector(source_id, "tool_result", budget)
        if isinstance(response, str):
            c.text("text", response, 0, "")
        elif isinstance(response, list):
            _content(c, response)
        elif isinstance(response, dict):
            blocks = response.get("content")
            if isinstance(event.get("turn_id"), str) and isinstance(blocks, list):
                # Codex passes the MCP envelope. Scan model-facing text and structured
                # data, excluding transport metadata and non-text content blocks.
                _content(c, blocks)
                structured = response.get("structuredContent")
                if isinstance(structured, dict):
                    c.chars += len(json.dumps(structured, ensure_ascii=False))
                    c._walk(structured, "response", 0)
            else:
                c.chars = len(json.dumps(response, ensure_ascii=False, default=str))
                c._walk(response, "response", 0)
        else:
            return undecodable()
    else:
        return undecodable()
    outcome = "partial" if c.reason else "complete"
    return Ingested(c.fields, outcome, c.reason, tool, use_id, c.chars > PREVIEW_LIMIT)
