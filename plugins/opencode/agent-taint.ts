import { execFileSync } from "node:child_process";

export const AgentTaintPlugin = async ({ directory }: { directory: string }) => {
  const runHook = (phase: "pre" | "post", payload: Record<string, unknown>) => {
    execFileSync("agent-taint", ["hook", "opencode", phase], {
      cwd: directory,
      input: JSON.stringify({ ...payload, directory }),
      stdio: ["pipe", "inherit", "inherit"],
    });
  };

  return {
    "tool.execute.before": async (
      input: { sessionID?: string; tool?: string },
      output: { args?: unknown }
    ) => {
      runHook("pre", { sessionID: input.sessionID, tool: input.tool, args: output?.args });
    },
    "tool.execute.after": async (input: {
      sessionID?: string;
      tool?: string;
      args?: unknown;
    }) => {
      runHook("post", { sessionID: input.sessionID, tool: input.tool, args: input.args });
    },
  };
};
