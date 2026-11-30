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


_SCHEMA_TEXT = {"description", "title"}
_SCHEMA_VALUES = {"enum", "default", "examples"}
_SCHEMA_MAPS = {
    "properties",
    "patternProperties",
    "$defs",
    "definitions",
    "dependentSchemas",
    "dependencies",
}


@dataclass(frozen=True)
class _Schema:
    node: object
    members: bool = False

    def children(self, path: str, depth: int) -> Iterator[_Item]:
        if isinstance(self.node, list):
            for i, value in enumerate(self.node):
                yield _Schema(value), f"{path}[{i}]", depth + 1, None
        elif isinstance(self.node, dict):
            for i, (key, value) in enumerate(self.node.items()):
                if self.members:
                    child = _Schema(value)
                elif key in _SCHEMA_MAPS:
                    child = _Schema(value, members=True)
                elif key in _SCHEMA_VALUES or (key in _SCHEMA_TEXT and isinstance(value, str)):
                    child = value
                else:
                    # Traverse nested schema keywords and extensions; unselected scalars
                    # still count toward the node budget and are never added as text.
                    child = _Schema(value) if isinstance(value, (dict, list)) else None
                yield child, f"{path}.#{i}", depth + 1, None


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
        # Second readings of a list result's blocks, appended after all its blocks.
        # Readings beyond a list result's block text, appended after all its blocks:
        # second readings of a block, then the other members of blocks and objects.
        # Block text has priority: it fills the budget alone, these what remains. They
        # take sources of their own (`.mN`), so block text keeps its `.jN` sources.
        self.second: list[Field] = []
        self.extra: list[Field] = []
        self.mode = ""  # "", "second" or "member": where `add` puts a field
        self.mleaves = 0
        self.run2: tuple[str, int, int] | None = None  # second readings' (source, b, blk)

    def full(self) -> bool:
        # Second readings outrank members: they ignore buffered members, which the
        # final merge trims first, so a block's members cannot crowd out a later one's
        # second reading (#8). Members count everything buffered.
        used = len(self.fields)
        if self.mode:
            used += len(self.second)
        if self.mode == "member":
            used += len(self.extra)
        if used >= self.budget.max_fields:
            self.reason = self.reason or "field-budget"
            return True
        return False

    def add(self, source_id: str, locator: str, text: str, block: int) -> None:
        if not self.full():
            target = {"": self.fields, "second": self.second, "member": self.extra}[self.mode]
            target.append(Field(source_id, self.surface, locator, text, block))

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
        if self.mode:
            self.mleaves += 1
            return f"{self.source_id}.m{self.mleaves}"
        self.leaves += 1
        return f"{self.source_id}.j{self.leaves}"

    def _children(
        self, node: dict | list, path: str, depth: int, skip: dict | None = None
    ) -> Iterator[_Item]:
        """A container's children, made one at a time. A string leaf carries its
        (source_id, block): values of different object members are separate sources;
        consecutive strings of one array share a source with consecutive blocks, so they
        join like sibling text blocks."""
        if isinstance(node, dict):
            left_out = skip.get(id(node), ()) if skip else ()
            for i, (k, v) in enumerate(node.items()):
                if k in left_out:
                    continue  # read already, or not text (binary data, metadata)
                yield v, f"{path}.#{i}", depth + 1, None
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
        skip: dict | None = None,
        free_root: bool = False,
    ) -> None:
        """`depth` is the root's depth (its enclosing containers plus one); `count`
        adds each string leaf to `chars`, for callers that do not size the root;
        `skip` maps id(object) to the member keys left out of it; `free_root` does
        not charge the root to the node budget."""
        # Iterative, depth-first in document order; depth counts enclosing containers.
        stack: list[Iterator[_Item]] = [iter([(root, "$", depth, None)])]
        node_cap = self.budget.max_fields * 10
        while stack:
            item = next(stack[-1], None)
            if item is None:
                stack.pop()
                continue
            node, path, depth, where = item
            if not (free_root and path == "$"):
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
            elif isinstance(node, (dict, list, _Schema)):
                children = (
                    self._children(node, path, depth, skip)
                    if isinstance(node, (dict, list))
                    else node.children(path, depth)
                )
                if depth > self.budget.max_depth:
                    # Over the limit only when something is left out (a content
                    # block's members may all be binary data or metadata).
                    if next(children, None) is not None:
                        self.reason = self.reason or "depth"
                    continue
                stack.append(children)


_UNPARSEABLE = object()
_DEFAULT_BUDGET = Budget()


# MCP content block types. A block's `text`, else `resource.text`, is read as its text;
# its other members are walked like any object, leaving out binary data and metadata.
_BLOCK_TYPES = frozenset({"text", "image", "audio", "resource", "resource_link"})
_NOT_TEXT = frozenset({"data", "blob", "mimeType", "uri", "size", "annotations", "_meta"})
_BLOCK_NOT_TEXT = _NOT_TEXT | {"type"}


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
    while stack:
        top, path, depth = stack[-1]
        item = next(top, None)
        if item is None:
            stack.pop()
            continue
        if c.full():
            break
        i, block = item
        here = f"{path}[{i}]"
        if isinstance(block, list):
            # Wrapping costs node budget; past the cap (or the depth limit) a wrapped
            # list is left out, but later blocks are still read.
            c.visited += 1
            if c.visited > node_cap:
                c.reason = c.reason or "field-budget"
            elif depth >= c.budget.max_depth:
                if block:  # an empty list leaves nothing out
                    c.reason = c.reason or "depth"
            else:
                stack.append((iter(enumerate(block)), here, depth + 1))
            continue
        if depth > 1 and not (isinstance(block, dict) and not _is_block(block)):
            # A nested entry costs node budget (an untyped object is charged by its
            # walk); past the cap it is left out, but top-level blocks are still read.
            c.visited += 1
            if c.visited > node_cap:
                c.reason = c.reason or "field-budget"
                continue
        if isinstance(block, str):
            c.text(here, block, n, here)
            n += 1
        elif isinstance(block, dict):
            # Only an entry that yields block text takes a block number, so an empty
            # or untyped entry between two sibling blocks does not separate them.
            if _block(c, block, here, n, depth):
                n += 1
            inner = block.get("content")
            if not _is_block(block) and isinstance(inner, list) and inner:
                # An object's content list is read like the blocks it wraps; the list
                # sits two containers below this one (the object, then the list).
                c.visited += 1
                if c.visited > node_cap:
                    c.reason = c.reason or "field-budget"
                elif depth + 1 >= c.budget.max_depth:
                    c.reason = c.reason or "depth"
                else:
                    stack.append((iter(enumerate(inner)), f"{here}.content", depth + 2))
    # Second readings come after all blocks, so they never sit between two sibling text
    # blocks and break the directive context carried from one to the next. Block text
    # has priority for the field budget.
    later = c.second + c.extra
    room = max(c.budget.max_fields - len(c.fields), 0)
    if len(later) > room:
        c.reason = c.reason or "field-budget"
    c.fields.extend(later[:room])
    c.second.clear()
    c.extra.clear()


def _block(c: _Collector, block: dict, here: str, b: int, depth: int) -> bool:
    """Read one object entry; True when it yields block text or is a content block."""
    # Typed or not, the block's text is its nonempty `text`, else `resource.text`, else
    # an empty `text`: read in place, so JSON in it is expanded and it joins with its
    # siblings. A second nonempty reading is kept apart, joined only with the second
    # readings of consecutive blocks.
    typed = _is_block(block)
    text = block.get("text")
    resource = block.get("resource")
    inner = resource.get("text") if isinstance(resource, dict) else None
    left_out: dict[int, set[str]] = {id(block): set(_BLOCK_NOT_TEXT if typed else ())}
    readings = []
    if isinstance(text, str):
        readings.append((f"{here}.text", text))
        left_out[id(block)].add("text")
    if isinstance(resource, dict):
        # MCP resource metadata is left out only of a content block's resource.
        gone = left_out[id(resource)] = set(_NOT_TEXT if typed else ())
        if isinstance(inner, str):
            readings.append((f"{here}.resource.text", inner))
            gone.add("text")
        if not any(k not in gone for k in resource):
            left_out[id(block)].add("resource")  # nothing left in it to read
    if not typed and isinstance(block.get("content"), list):
        left_out[id(block)].add("content")  # read like blocks by the caller
    primary = next((r for r in readings if r[1]), readings[0] if readings else None)
    if primary is not None:
        c.text(primary[0], primary[1], b, primary[0])
    c.mode = "second"
    try:
        for r in readings:
            if r is not primary and r[1]:
                run = c.run2
                if run is not None and run[1] == b - 1:
                    sid, blk = run[0], run[2] + 1
                else:
                    sid, blk = c._new_source(), 0
                c.run2 = (sid, b, blk)
                c.text(r[0], r[1], blk, r[0], source=sid)
        # The other members are walked like a dict response, so wrapping or an
        # unexpected shape cannot turn their string values into a silent skip.
        c.mode = "member"
        skip = {k: frozenset(v) for k, v in left_out.items()}
        c._walk(block, here, b, depth + 1, count=True, skip=skip, free_root=typed)
    finally:
        c.mode = ""
    return typed or primary is not None


def _envelope(c: _Collector, blocks: list, response: dict) -> None:
    _content(c, blocks)
    structured = response.get("structuredContent")
    if isinstance(structured, dict):
        c.chars += len(json.dumps(structured, ensure_ascii=False))
        c._walk(structured, "response", 0)


# pi's own MCP tools, as the pi extension lists them (COVERED in extensions/context-audit.ts).
PI_MCP_TOOLS = frozenset(
    {
        "codemode",
        "tool_search",
        "list_mcp_resources",
        "list_mcp_resource_templates",
        "read_mcp_resource",
    }
)


def pi_names_mcp(tool: str) -> bool:
    """Whether the pi extension reads this tool's details as pi's MCP support writes them.

    Any other tool it watches is one pi did not ship, whose details are its own."""
    return tool.startswith("mcp__") or tool in PI_MCP_TOOLS


def pi_delivered_content(event: dict, blocks: list, *, waive_envelope_check: bool) -> list:
    """Remove pi's verified cut note from the delivered view, leaving the event intact."""
    path = event.get("cut_output_path")
    if not isinstance(path, str) or not path:
        return blocks
    suffix = f"\n\n[Full output: {path} (read it with offset/limit)]"
    text_blocks = [
        (i, block)
        for i, block in enumerate(blocks)
        if isinstance(block, dict) and block.get("type") == "text"
    ]
    if len(text_blocks) != 1:
        return blocks
    ((index, block),) = text_blocks
    text = block.get("text")
    if not isinstance(text, str) or not text.endswith(suffix):
        return blocks
    if not waive_envelope_check:
        envelope = event.get("envelope")
        raw = envelope.get("content") if isinstance(envelope, dict) else None
        if not isinstance(raw, list):
            return blocks
        texts = [
            part["text"]
            for part in raw
            if isinstance(part, dict)
            and part.get("type") == "text"
            and isinstance(part.get("text"), str)
        ]
        if any(t.endswith(suffix) for t in (*texts, "\n".join(texts), "".join(texts))):
            return blocks
    return [*blocks[:index], {**block, "text": text.removesuffix(suffix)}, *blocks[index + 1 :]]


def from_pi_metadata(item: dict, budget: Budget = _DEFAULT_BUDGET) -> Ingested:
    server, kind = item.get("server"), item.get("kind")
    if not isinstance(server, str) or kind not in ("tool", "server"):
        return Ingested([], "not_scanned", "undecodable", "", "", False)
    if item.get("omitted") is True:
        return Ingested([], "not_scanned", "oversized-event", "", "", False)
    # The surfaces the rules already define for this text (`text.SURFACES`).
    surface = "tool_description" if kind == "tool" else "server_instructions"
    c = _Collector(source_id_for("", server), surface, budget)
    key = "description" if kind == "tool" else "instructions"
    value = item.get(key)
    if isinstance(value, str):
        c.add(c.source_id, f"{kind}.{key}", value, 0)
    params = item.get("parameters")
    if kind == "tool" and isinstance(params, dict):
        c.surface = "param_description"
        c._walk(_Schema(params), "tool.parameters", 0)
    return Ingested(c.fields, "partial" if c.reason else "complete", c.reason, "", "", False)


def from_pi_event(event: dict, budget: Budget = _DEFAULT_BUDGET, *, raw: bool = False) -> Ingested:
    """Ingest one pi result view independently of the other."""
    tool = event.get("tool_name")
    tool = tool if isinstance(tool, str) else ""
    use_id = event.get("tool_use_id")
    use_id = use_id if isinstance(use_id, str) else ""
    server = event.get("mcp_server")
    name = server.get("name") if isinstance(server, dict) else None
    source_id = source_id_for(tool, name if isinstance(name, str) else None)
    surface = "tool_error" if event.get("is_error") is True else "tool_result"
    c = _Collector(source_id, surface, budget)
    response = event.get("envelope" if raw else "content")
    if raw and isinstance(response, dict):
        blocks = response.get("content")
        if isinstance(blocks, list):
            _envelope(c, blocks, response)
        else:
            c._walk(response, "response", 0, count=True)
    elif not raw and isinstance(response, list):
        # Read like any list result, so a non-text block (an embedded resource) is covered too.
        _content(c, pi_delivered_content(event, response, waive_envelope_check=False))
    else:
        return Ingested([], "not_scanned", "undecodable", tool, use_id, False)
    outcome = "partial" if c.reason else "complete"
    return Ingested(c.fields, outcome, c.reason, tool, use_id, c.chars > PREVIEW_LIMIT)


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
                _envelope(c, blocks, response)
            else:
                c.chars = len(json.dumps(response, ensure_ascii=False, default=str))
                c._walk(response, "response", 0)
        else:
            return undecodable()
    else:
        return undecodable()
    outcome = "partial" if c.reason else "complete"
    return Ingested(c.fields, outcome, c.reason, tool, use_id, c.chars > PREVIEW_LIMIT)
