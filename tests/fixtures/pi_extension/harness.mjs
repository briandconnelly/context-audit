// Drives extensions/context-audit.ts with a fake pi and fake contexts, then prints a JSON
// transcript. Usage: node harness.mjs <extension.ts> <scenario.json>
//
// scenario: {options?: {resultTimeoutMs, pingTimeoutMs}, tools?: [...], getAllToolsThrows?,
//            steps: [{op, event?, ctx?: {hasUI, notifyThrows, session: {id, file} | null},
//                     wait?: bool}]}
// An event may name a "poison" (cycle | bigint) that makes it unserializable.
// op is session_start | tool_call | tool_result | session_shutdown | sleep (event.ms) | settle.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

const [extensionPath, scenarioPath] = process.argv.slice(2);
const scenario = JSON.parse(readFileSync(scenarioPath, "utf8"));
const out = { registered: [], steps: [], notify: [], stderr: [], forbidden: [] };

process.stderr.write = (chunk) => {
  out.stderr.push(String(chunk));
  return true;
};

const handlers = {};
const pi = {
  on(name, handler) {
    out.registered.push(name);
    handlers[name] = handler;
  },
  getAllTools() {
    if (scenario.getAllToolsThrows) throw new Error("getAllTools failed");
    return scenario.tools ?? [];
  },
};
for (const name of [
  "sendMessage",
  "sendUserMessage",
  "appendEntry",
  "registerTool",
  "registerCommand",
  "registerShortcut",
  "registerFlag",
  "exec",
]) {
  pi[name] = () => out.forbidden.push(name);
}

function context(spec = {}) {
  const ctx = {
    hasUI: spec.hasUI ?? true,
    ui: {
      notify: (message, level) => {
        if (spec.notifyThrows) throw new Error("notify failed");
        out.notify.push([message, level]);
      },
    },
  };
  if (spec.session !== null) {
    const session = spec.session ?? { id: "sess-1", file: "/tmp/sess-1.jsonl" };
    ctx.sessionManager = { getSessionId: () => session.id, getSessionFile: () => session.file };
  }
  return ctx;
}

const mod = await import(pathToFileURL(extensionPath).href);
if (scenario.options) {
  mod.createExtension({ ...mod.defaultOptions(), ...scenario.options })(pi);
} else {
  mod.default(pi);
}

const pending = [];
for (const step of scenario.steps) {
  if (step.op === "sleep") {
    await new Promise((r) => setTimeout(r, step.event.ms));
    continue;
  }
  if (step.op === "settle") {
    await Promise.all(pending);
    continue;
  }
  if (step.tools !== undefined) scenario.tools = step.tools;
  const event = step.event ?? {};
  // JSON cannot carry what JSON.stringify rejects, so the scenario names it instead.
  if (event.poison === "cycle") {
    event.structuredContent = { content: [] };
    event.structuredContent.self = event.structuredContent;
  }
  if (event.poison === "bigint") event.structuredContent = { n: 1n };
  const record = { op: step.op };
  out.steps.push(record);
  const started = performance.now();
  try {
    const value = handlers[step.op](event, context(step.ctx));
    record.sync_ms = performance.now() - started;
    record.is_promise = value instanceof Promise;
    const settled = Promise.resolve(value).then(
      (v) => {
        record.returned = v === undefined ? "undefined" : v;
        record.ms = performance.now() - started;
      },
      () => {
        record.rejected = true;
      },
    );
    if (step.wait === false) pending.push(settled);
    else await settled;
  } catch {
    record.threw = true;
  }
}
await Promise.all(pending);
process.stdout.write(JSON.stringify(out));
process.exit(0);
