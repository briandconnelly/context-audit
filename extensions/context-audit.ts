// context-audit for pi: hands tool results and MCP registry metadata to bin/context-audit-hook.
//
// Covered: MCP tools and pi's own MCP tools, by name, and every other tool the registry says
// pi did not ship (an extension's or an embedding application's), by where it came from.
// Guarantees:
// - Warn-only: never blocks a tool call, never alters a tool result (tool_result returns nothing).
// - Fail-open: a missing launcher, missing Python, crash, timeout or full queue loses only the
//   observation; the owner is told once per session that some results were not scanned.
// - Owner-only: warnings go to ctx.ui.notify, or to stderr without a UI; nothing goes to the
//   model, and only the hook's fixed "context-audit: " messages are ever shown.
// - Sent to the hook (on stdin, nowhere else): session id and file, tool call ids, tool name,
//   MCP server name when known, error flag, and the result's content and structuredContent.
//   A tool covered only for where it came from is sent by name alone: its `details` are its
//   own, so they are never read as an MCP server name or as pi's saved-output path.
//   The launcher runs as `sh <launcher> --host=pi`.
// - Bounded: each observation has one deadline from the moment it is asked for, queued or
//   running, so a tool_result handler waits at most about resultTimeoutMs. A launcher that
//   overruns, overflows stdout, or outlives its session is killed with its whole process group.
// - De-duplicated: a warning for a nested (codemode) result is remembered, per session and in
//   memory only, by the opaque finding digests the hook returns; the parent's own result is not
//   warned about again when it announces only those same findings.
import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const RESULT_TIMEOUT_MS = 5_000;
const PING_TIMEOUT_MS = 5_000;
const MAX_CHILDREN = 4;
const MAX_QUEUED = 64;
const MAX_STDOUT_BYTES = 64 * 1024;
const MAX_EVENT_BYTES = 3.5 * 1024 * 1024;
// Each item has its own scan budget. Leave room for startup and state writes within the job deadline.
const MAX_METADATA_ITEMS = 24;
const MAX_MESSAGE_CHARS = 500;
const MAX_DIGESTS = 64;
const MAX_REMEMBERED = 256;
const PREFIX = "context-audit: ";
const NOT_SCANNED = "context-audit: some tool results were not scanned. See: context-audit status";
const METADATA_NOT_SCANNED =
  "context-audit: some MCP tool metadata was not scanned. See: context-audit status";
const NO_PYTHON = "context-audit: not scanning. Python 3.13 or newer was not found on PATH.";
const HOOK_FAILED = "context-audit: not scanning. The hook could not be run.";
const COVERED = new Set([
  "codemode",
  "tool_search",
  "list_mcp_resources",
  "list_mcp_resource_templates",
  "read_mcp_resource",
]);

export interface Options {
  launcher: string;
  resultTimeoutMs: number;
  pingTimeoutMs: number;
}

export function defaultOptions(): Options {
  const here = dirname(fileURLToPath(import.meta.url));
  return {
    launcher: join(here, "..", "bin", "context-audit-hook"),
    resultTimeoutMs: RESULT_TIMEOUT_MS,
    pingTimeoutMs: PING_TIMEOUT_MS,
  };
}

/** An MCP tool or one of pi's own MCP tools, going by its name. */
export function isCovered(name: unknown): boolean {
  return typeof name === "string" && (name.startsWith("mcp__") || COVERED.has(name));
}

/** A registry entry that says pi did not ship the tool. One that says nothing is not one. */
export function isForeign(tool: any): boolean {
  const source = tool?.sourceInfo?.source;
  return typeof source === "string" && source !== "" && source !== "builtin";
}

/** The hook's message, only when it is a short fixed-prefix string with no control characters. */
export function validMessage(value: unknown): string | null {
  if (typeof value !== "string" || !value.startsWith(PREFIX)) return null;
  if (value.length > MAX_MESSAGE_CHARS || /[\u0000-\u001f\u007f-\u009f]/.test(value)) return null;
  return value;
}

/** The hook's finding digests, only when they are at most 64 strings of 16 lowercase hex. */
export function validDigests(value: unknown): string[] | null {
  if (!Array.isArray(value) || value.length > MAX_DIGESTS) return null;
  return value.every((d) => typeof d === "string" && /^[0-9a-f]{16}$/.test(d)) ? value : null;
}

function parseObject(stdout: string | null): Record<string, unknown> | null {
  if (!stdout) return null;
  try {
    const value: unknown = JSON.parse(stdout);
    return value && typeof value === "object" && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function nonEmpty(value: unknown): string | null {
  return typeof value === "string" && value !== "" ? value : null;
}

interface MetadataEntry {
  key: string;
  version: { hash: string };
  text: string;
}

interface Job {
  input: string;
  deadline: number; // Date.now() by which the observation ends, queued or running
  expire?: NodeJS.Timeout; // while queued
  resolve: (stdout: string | null) => void;
}

// The launcher and anything it started (sh runs interpreter checks before exec).
function killGroup(child: ChildProcess): void {
  try {
    if (child.pid === undefined) throw new Error("no pid");
    process.kill(-child.pid, "SIGKILL");
  } catch {
    child.kill("SIGKILL");
  }
}

export function createExtension(options: Options) {
  return function contextAudit(pi: any): void {
    const live = new Set<ChildProcess>();
    const queue: Job[] = [];
    let scanning: "pending" | "on" | "off" = "pending";
    let generation = 0;
    let missed = 0; // failed or dropped observations this session
    // Parent tool call id -> digests of nested warnings shown this session, oldest first.
    const remembered = new Map<string, Set<string>>();
    const metadataHashes = new Map<string, MetadataEntry["version"]>();
    const metadataWarnings = new Set<string>();
    // Ids of calls covered when they were requested, so a registry that changes during a
    // call cannot leave a counted request without its result.
    const coveredCalls = new Set<string>();

    // "mcp" by name; "other" when the registry says pi did not ship the tool; else null.
    // The registry is read each time: a tool can be registered or replaced mid-session.
    function coverage(name: unknown): "mcp" | "other" | null {
      if (typeof name !== "string") return null;
      if (isCovered(name)) return "mcp";
      try {
        const foreign = pi.getAllTools().some((t: any) => t?.name === name && isForeign(t));
        return foreign ? "other" : null;
      } catch {
        return null;
      }
    }

    function rememberDigests(known: Set<string>, digests: string[]): void {
      for (const d of digests) known.add(d);
      while (known.size > MAX_REMEMBERED) known.delete(known.values().next().value as string);
    }

    function alreadyShown(known: Set<string> | undefined, digests: string[] | null): boolean {
      return digests !== null && digests.length > 0 && digests.every((d) => known?.has(d));
    }

    // True when the message was handed to the UI or stderr.
    function show(ctx: any, message: string): boolean {
      try {
        if (ctx?.hasUI) ctx.ui.notify(message, "warning");
        else process.stderr.write(message + "\n");
        return true;
      } catch {
        // Nothing to fall back to; the warning is lost, the tool is not affected.
        return false;
      }
    }

    function remember(parent: string, digests: string[]): void {
      const known = remembered.get(parent) ?? new Set<string>();
      rememberDigests(known, digests);
      remembered.set(parent, known);
      while (remembered.size > MAX_REMEMBERED) {
        remembered.delete(remembered.keys().next().value as string);
      }
    }

    function lost(ctx: any, from: number, message = NOT_SCANNED): void {
      if (from !== generation) return;
      missed += 1;
      if (missed === 1) show(ctx, message);
    }

    // Resolves to the child's stdout, or null when it failed, timed out or was dropped.
    function run(input: string, timeoutMs: number): Promise<string | null> {
      return new Promise((resolve) => {
        const job: Job = { input, deadline: Date.now() + timeoutMs, resolve };
        if (live.size < MAX_CHILDREN) start(job);
        else if (queue.length < MAX_QUEUED) {
          job.expire = setTimeout(() => {
            const at = queue.indexOf(job);
            if (at !== -1) queue.splice(at, 1);
            resolve(null);
          }, timeoutMs);
          job.expire.unref();
          queue.push(job);
        } else resolve(null);
      });
    }

    function next(): void {
      const job = queue.shift();
      if (job === undefined) return;
      clearTimeout(job.expire);
      start(job);
    }

    // Ends every waiting and running observation (a new session, or shutdown).
    function stopAll(): void {
      generation += 1;
      remembered.clear();
      metadataHashes.clear();
      metadataWarnings.clear();
      coveredCalls.clear();
      for (const job of queue.splice(0)) {
        clearTimeout(job.expire);
        job.resolve(null);
      }
      for (const child of live) killGroup(child);
    }

    // An observation failed unless the hook exited 0 with nothing or with a JSON object.
    function failed(stdout: string | null): boolean {
      return stdout === null || (stdout.trim() !== "" && parseObject(stdout) === null);
    }

    function start(job: Job): void {
      let child: ChildProcess;
      let done = false;
      const chunks: Buffer[] = [];
      let size = 0;
      const finish = (stdout: string | null) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        live.delete(child);
        job.resolve(stdout);
        next();
      };
      const timer = setTimeout(() => {
        if (child) killGroup(child);
        finish(null);
      }, job.deadline - Date.now());
      timer.unref();
      if (job.deadline <= Date.now()) {
        finish(null);
        return;
      }
      try {
        child = spawn("sh", [options.launcher, "--host=pi"], {
          stdio: ["pipe", "pipe", "ignore"],
          detached: true,
        });
      } catch {
        finish(null);
        return;
      }
      live.add(child);
      child.on("error", () => finish(null));
      child.stdin?.on("error", () => {});
      child.stdout?.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > MAX_STDOUT_BYTES) {
          killGroup(child);
          finish(null);
        } else chunks.push(chunk);
      });
      child.on("close", (code) => {
        finish(code === 0 ? Buffer.concat(chunks).toString("utf8") : null);
      });
      child.stdin?.end(job.input);
    }

    function sessionFields(ctx: any, hookEvent: string) {
      const session = (method: string): string | null => {
        try {
          const value = ctx?.sessionManager?.[method]?.();
          return typeof value === "string" ? value : null;
        } catch {
          return null;
        }
      };
      return {
        host: "pi",
        hook_event_name: hookEvent,
        session_id: session("getSessionId"),
        transcript_path: session("getSessionFile"),
      };
    }

    function base(name: string, event: any, ctx: any, hookEvent: string, server: string | null) {
      const out: Record<string, unknown> = {
        ...sessionFields(ctx, hookEvent),
        tool_use_id: typeof event.toolCallId === "string" ? event.toolCallId : null,
        parent_tool_use_id: nonEmpty(event.parentToolCallId),
        tool_name: name,
      };
      if (server !== null) out.mcp_server = { name: server };
      return out;
    }

    function serverFor(name: string, event: any): string | null {
      if (!isCovered(name)) return null;
      const direct = nonEmpty(event?.details?.server);
      if (direct !== null || !name.startsWith("mcp__")) return direct;
      try {
        const tool = pi.getAllTools().find((t: any) => t?.name === name);
        return nonEmpty(tool?.namespace?.aliases?.[0]);
      } catch {
        return null;
      }
    }

    function serialize(event: Record<string, unknown>): string {
      let text = JSON.stringify(event);
      if (Buffer.byteLength(text) <= MAX_EVENT_BYTES) return text;
      event.envelope = null;
      event.envelope_omitted = true;
      text = JSON.stringify(event);
      if (Buffer.byteLength(text) <= MAX_EVENT_BYTES) return text;
      event.content = [];
      event.content_omitted = true;
      text = JSON.stringify(event);
      if (Buffer.byteLength(text) <= MAX_EVENT_BYTES || !("cut_output_path" in event)) return text;
      delete event.cut_output_path;
      return JSON.stringify(event);
    }

    pi.on("session_start", async (_event: any, ctx: any) => {
      try {
        stopAll();
        const mine = generation;
        scanning = "pending";
        missed = 0;
        const stdout = await run(
          JSON.stringify({ host: "pi", hook_event_name: "Ping" }),
          options.pingTimeoutMs,
        );
        const reply = parseObject(stdout);
        if (mine !== generation) return;
        if (reply?.ok === true) {
          scanning = "on";
          return;
        }
        scanning = "off";
        // The launcher exits 0 and prints nothing when it finds no interpreter to run.
        const silent = stdout !== null && stdout.trim() === "";
        show(ctx, validMessage(reply?.systemMessage) ?? (silent ? NO_PYTHON : HOOK_FAILED));
      } catch {
        // Fail open.
      }
    });

    function sendMetadata(input: string, batch: MetadataEntry[], ctx: any, from: number): void {
      const versions = batch.map(({ key, version }) => ({ key, version }));
      for (const { key, version } of versions) metadataHashes.set(key, version);
      void run(input, options.resultTimeoutMs).then((stdout) => {
        if (from !== generation) return;
        if (failed(stdout)) {
          for (const { key, version } of versions) {
            if (metadataHashes.get(key) === version) metadataHashes.delete(key);
          }
          lost(ctx, from, METADATA_NOT_SCANNED);
          return;
        }
        const reply = parseObject(stdout);
        const message = validMessage(reply?.systemMessage);
        const digests = validDigests(reply?.digests);
        if (message === null) return;
        // Announce the same flagged metadata once per session. A result that carries the
        // same text is still announced: its evidence can be shown, metadata's cannot.
        if (alreadyShown(metadataWarnings, digests)) return;
        if (show(ctx, message) && digests !== null) rememberDigests(metadataWarnings, digests);
      }).catch(() => {});
    }

    pi.on("before_provider_request", (_event: any, ctx: any) => {
      try {
        if (scanning === "off") return undefined;
        const from = generation;
        const header = JSON.stringify(sessionFields(ctx, "ToolMetadata")).slice(0, -1) + ',"items":[';
        const overhead = Buffer.byteLength(header) + 2; // closing brackets
        const namespaces = new Set<string>();
        const changed: MetadataEntry[] = [];
        const present = new Set<string>(); // every identity in the registry now

        function collect(identity: Record<string, string>, fields: Record<string, unknown>): void {
          const key = JSON.stringify(identity);
          present.add(key);
          let text = JSON.stringify({ ...identity, ...fields });
          const hash = createHash("sha256").update(text).digest("hex");
          if (metadataHashes.get(key)?.hash === hash) return;
          if (overhead + Buffer.byteLength(text) > MAX_EVENT_BYTES) {
            text = JSON.stringify({ ...identity, omitted: true });
          }
          changed.push({ key, version: { hash }, text });
        }

        for (const tool of pi.getAllTools()) {
          const name = nonEmpty(tool?.name);
          if (name === null) continue;
          const namespace = nonEmpty(tool.namespace?.name);
          const hasNamespace = namespace?.startsWith("mcp__");
          if (!hasNamespace && !name.startsWith("mcp__")) continue;
          const server = (hasNamespace
            ? nonEmpty(tool.namespace?.aliases?.[0]) ?? namespace.slice(5)
            : name.slice(5).split("__", 1)[0]);
          if (!server) continue;
          collect({ kind: "tool", server, tool: name }, {
            description: typeof tool.description === "string" ? tool.description : "",
            parameters: tool.parameters ?? null,
          });
          if (hasNamespace && !namespaces.has(namespace)) {
            namespaces.add(namespace);
            const instructions = tool.namespace.instructions;
            collect({ kind: "server", server }, {
              instructions: typeof instructions === "string" ? instructions : "",
            });
          }
        }

        // Remember every identity still registered, however many, so unchanged metadata is
        // never sent again; forget the ones that left the registry.
        for (const key of [...metadataHashes.keys()]) {
          if (!present.has(key)) metadataHashes.delete(key);
        }

        let batch: MetadataEntry[] = [];
        let size = overhead;
        for (const entry of changed) {
          const bytes = Buffer.byteLength(entry.text);
          if (overhead + bytes > MAX_EVENT_BYTES) {
            lost(ctx, from, METADATA_NOT_SCANNED);
            continue;
          }
          if (
            batch.length >= MAX_METADATA_ITEMS ||
            size + bytes + Number(batch.length > 0) > MAX_EVENT_BYTES
          ) {
            sendMetadata(header + batch.map((item) => item.text).join(",") + "]}", batch, ctx, from);
            batch = [];
            size = overhead;
          }
          size += bytes + Number(batch.length > 0);
          batch.push(entry);
        }
        if (batch.length) {
          sendMetadata(header + batch.map((item) => item.text).join(",") + "]}", batch, ctx, from);
        }
      } catch {
        // Fail open. The request is never transformed or held for a hook reply.
      }
      return undefined;
    });

    pi.on("tool_call", (event: any, ctx: any) => {
      try {
        const name = event?.toolName;
        if (scanning === "off" || coverage(name) === null) return undefined;
        if (typeof event.toolCallId === "string") {
          coveredCalls.add(event.toolCallId);
          while (coveredCalls.size > MAX_REMEMBERED) {
            coveredCalls.delete(coveredCalls.values().next().value as string);
          }
        }
        const from = generation;
        const input = JSON.stringify(base(name, event, ctx, "PreToolUse", serverFor(name, event)));
        run(input, options.resultTimeoutMs).then(
          (stdout) => {
            if (failed(stdout)) lost(ctx, from);
          },
          () => {},
        );
      } catch {
        // A throw here would block the tool call.
      }
      return undefined;
    });

    pi.on("tool_result", async (event: any, ctx: any) => {
      try {
        const name = event?.toolName;
        if (scanning === "off" || typeof name !== "string") return undefined;
        const requested = coveredCalls.delete(event.toolCallId);
        if (!requested && coverage(name) === null) return undefined;
        const from = generation;
        let input: string;
        try {
          const hookEvent = base(name, event, ctx, "PostToolUse", serverFor(name, event));
          hookEvent.is_error = event.isError === true;
          hookEvent.content = Array.isArray(event.content) ? event.content : [];
          hookEvent.envelope = event.structuredContent ?? null;
          const cutPath = isCovered(name) ? event.details?.fullOutputPath : undefined;
          if (typeof cutPath === "string") hookEvent.cut_output_path = cutPath;
          input = serialize(hookEvent);
        } catch {
          lost(ctx, from);
          return undefined;
        }
        const stdout = await run(input, options.resultTimeoutMs);
        if (from !== generation) return undefined;
        const id = typeof event.toolCallId === "string" ? event.toolCallId : null;
        const parent = nonEmpty(event.parentToolCallId);
        // Only a result with no parent can repeat a nested warning; its entry ends here.
        const nested = parent === null && id !== null ? remembered.get(id) : undefined;
        if (nested !== undefined) remembered.delete(id as string);
        if (failed(stdout)) {
          lost(ctx, from);
          return undefined;
        }
        const reply = parseObject(stdout);
        const message = validMessage(reply?.systemMessage);
        if (message === null) return undefined;
        const digests = validDigests(reply?.digests);
        if (alreadyShown(nested, digests)) return undefined;
        if (show(ctx, message) && parent !== null && digests !== null) remember(parent, digests);
      } catch {
        // Fail open.
      }
      return undefined;
    });

    pi.on("session_shutdown", async () => {
      try {
        stopAll();
      } catch {
        // Nothing more to clean up.
      }
    });
  };
}

export default function (pi: any): void {
  createExtension(defaultOptions())(pi);
}
