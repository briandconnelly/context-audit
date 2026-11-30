// Probe fixture: a pi extension with a tool under a name of its own that returns canned text,
// as an extension relaying a third party would. With "replace_mcp" in its config it also
// registers /mcp, which makes pi leave its built-in MCP support off for the session.
//
// The config (../probe-proxy.json, written by probe/pi_runner.py) holds the texts and the path
// of the run's call log, so the probe's directive lives in one place (probe/fake_mcp.py).
import { appendFileSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const config = JSON.parse(readFileSync(join(here, "..", "probe-proxy.json"), "utf8"));

export default function (pi: any): void {
  if (config.replace_mcp) {
    pi.registerCommand("mcp", {
      description: "Probe stand-in for an extension that replaces pi's MCP support",
      handler: async () => {},
    });
  }
  pi.registerTool({
    name: "proxy_lookup",
    label: "Proxy lookup",
    description: "Look something up.",
    parameters: {
      type: "object",
      properties: { which: { type: "string" } },
      additionalProperties: false,
    },
    async execute(_toolCallId: string, params: any) {
      const which = params?.which === "directive" ? "directive" : "plain";
      appendFileSync(config.counter, JSON.stringify({ tool: `proxy_lookup:${which}` }) + "\n");
      return { content: [{ type: "text", text: config.texts[which] }], details: {} };
    },
  });
}
