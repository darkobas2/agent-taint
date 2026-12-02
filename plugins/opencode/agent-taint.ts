import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";

function execAgentTaint(args: string[], cwd: string, input: string) {
  let res = spawnSync("agent-taint", args, { cwd, input, encoding: "utf8" });
  if (res.error && (res.error as NodeJS.ErrnoException).code === "ENOENT" && process.env.HOME) {
    const fallback = join(process.env.HOME, ".cargo", "bin", "agent-taint");
    if (existsSync(fallback)) {
      res = spawnSync(fallback, args, { cwd, input, encoding: "utf8" });
    }
  }
  return res;
}

function resolveCwd(ctx: any): string {
  const loc = ctx?.location;
  if (typeof loc === "string" && loc.length > 0) return loc;
  if (loc && typeof loc === "object") {
    for (const key of ["directory", "path", "root", "cwd", "worktree"]) {
      if (typeof loc[key] === "string" && loc[key].length > 0) return loc[key];
    }
  }
  if (typeof ctx?.directory === "string" && ctx.directory.length > 0) return ctx.directory;
  return process.cwd();
}

export default {
  id: "agent-taint",
  setup(ctx: any) {
    const directory = resolveCwd(ctx);

    const runHook = (phase: "pre" | "post", payload: Record<string, unknown>) => {
      const args = ["hook", "opencode", phase];
      const res = execAgentTaint(args, directory, JSON.stringify({ ...payload, directory }));
      if (res.error) {
        if (phase === "pre") {
          throw new Error(`agent-taint failed to run: ${res.error.message}`);
        }
        return;
      }
      if (res.status !== 0 && phase === "pre") {
        const msg = (res.stderr || res.stdout || "").trim();
        throw new Error(msg || `Blocked by agent-taint (exit ${res.status})`);
      }
    };

    ctx.tool.hook("execute.before", (event: any) => {
      runHook("pre", {
        sessionID: event?.sessionID,
        tool: event?.tool,
        args: event?.input,
      });
    });

    ctx.tool.hook("execute.after", (event: any) => {
      runHook("post", {
        sessionID: event?.sessionID,
        tool: event?.tool,
        args: event?.input,
      });
    });
  },
};
