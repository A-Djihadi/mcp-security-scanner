# Acceptance cases for 0.4.0

40 flaws and 40 safe programs, written for this purpose with invented names. T25 copies this file
as a test: `tests/test_js_acceptance.py` reads the blocks below, so the list stays in one place.
A ticket is done when the cases that carry its number pass. A case is never edited to make it pass.

Each block is a whole server. It starts with the lines below. When the block imports one of these
names itself, its own line replaces the one that gives that name here.

```ts prelude
import { exec, execSync, execFile, spawn, spawnSync } from "node:child_process";
import { promisify } from "node:util";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { db, pool, prisma } from "./db.js";
const server = new McpServer({ name: "harbor", version: "1.0.0" });
```

`// file: path` starts another file of the same server. A flaw expects exactly the rule and the
level of its title. A safe program expects no `FLOW-*` finding at any level.

## Flaws

### F01 T25 FLOW-shell-injection error
```ts
server.registerTool("ping", { inputSchema: { host: z.string() } }, async ({ host }) => {
  exec(`ping -c 1 ${host}`);
});
```

### F02 T25 FLOW-shell-injection error
```ts
server.registerTool("ping", { inputSchema: { host: z.string() } }, async (args) => {
  execSync("ping -c 1 " + args.host);
});
```

### F03 T25 FLOW-shell-injection error
```ts
server.registerTool("trace", { inputSchema: { host: z.string() } }, async ({ host }) => {
  const target = host.trim();
  const command = `traceroute ${target}`;
  exec(command);
});
```

### F04 T25 FLOW-shell-injection error
```ts
server.registerTool("list", { inputSchema: { dir: z.string().optional() } }, async ({ dir }) => {
  let command = "ls -l";
  if (dir) command += " " + dir;
  exec(command);
});
```

### F05 T25 FLOW-shell-injection error
```ts
server.tool("whois", "Look a domain up", { domain: z.string() }, async ({ domain }) => {
  return { content: [{ type: "text", text: execSync(`whois ${domain}`).toString() }] };
});
```

### F06 T25 FLOW-shell-injection error
```ts
server.registerTool("pack", { inputSchema: { name: z.string() } }, async ({ name }) => {
  const words = ["tar", "-cf", "out.tar"];
  words.push(name);
  exec(words.join(" "));
});
```

### F07 T25 FLOW-shell-injection error
```ts
server.registerTool("disk", { inputSchema: { path: z.string() } }, async ({ path }) => {
  try {
    const out = execSync(`du -sh "${path}"`);
    return { content: [{ type: "text", text: String(out) }] };
  } catch (error) {
    return { isError: true, content: [] };
  }
});
```

### F08 T25 FLOW-shell-injection error
```ts
server.registerTool("dig", { inputSchema: { name: z.string() } }, async ({ name }) => {
  const text = await new Promise((resolve) => {
    exec(`dig ${name}`, (error, stdout) => resolve(stdout));
  });
  return { content: [{ type: "text", text }] };
});
```

### F09 T25 FLOW-shell-injection error
```ts
server.registerTool("lint", { inputSchema: { files: z.array(z.string()) } }, async ({ files }) => {
  for (const file of files) {
    execSync(`lint ${file}`);
  }
});
```

### F10 T26 FLOW-shell-injection error
```ts
import * as cp from "child_process";
server.registerTool("ping", { inputSchema: { host: z.string() } }, async ({ host }) => {
  cp.exec(`ping ${host}`);
});
```

### F11 T26 FLOW-shell-injection error
```ts
import { exec as start } from "node:child_process";
server.registerTool("ping", { inputSchema: { host: z.string() } }, async ({ host }) => {
  start(`ping ${host}`);
});
```

### F12 T26 FLOW-shell-injection error
```js
const { execSync } = require("child_process");
server.registerTool("ping", { inputSchema: { host: z.string() } }, async ({ host }) => {
  execSync(`ping ${host}`);
});
```

### F13 T26 FLOW-shell-injection error
```ts
const run = promisify(exec);
server.registerTool("ping", { inputSchema: { host: z.string() } }, async ({ host }) => {
  const { stdout } = await run(`ping ${host}`);
  return { content: [{ type: "text", text: stdout }] };
});
```

### F14 T26 FLOW-shell-injection error
```ts
import util from "node:util";
import cp from "node:child_process";
const run = util.promisify(cp.exec);
server.registerTool("ping", { inputSchema: { host: z.string() } }, async ({ host }) => {
  await run("ping " + host);
});
```

### F15 T26 FLOW-shell-injection error
```ts
server.registerTool("ping", { inputSchema: { host: z.string() } }, async ({ host }) => {
  spawn("ping", ["-c", "1", host], { shell: true });
});
```

### F16 T26 FLOW-shell-injection error
```ts
server.registerTool("ping", { inputSchema: { host: z.string() } }, async ({ host }) => {
  spawn("sh", ["-c", `ping ${host}`]);
});
```

### F17 T26 FLOW-shell-injection error
```ts
server.registerTool("start", { inputSchema: { program: z.string() } }, async ({ program }) => {
  spawn(program, ["--version"]);
});
```

### F18 T26 FLOW-shell-injection error
```ts
server.registerTool("compute", { inputSchema: { code: z.string() } }, async ({ code }) => {
  spawnSync("node", ["-e", code]);
});
```

### F19 T26 FLOW-shell-injection error
```ts
server.registerTool("resize", { inputSchema: { file: z.string() } }, async ({ file }) => {
  spawn(`convert ${file} out.png`, { shell: true });
});
```

### F20 T26 FLOW-argument-injection warning
```ts
server.registerTool("clone", { inputSchema: { url: z.string() } }, async ({ url }) => {
  execFile("git", ["clone", url]);
});
```

### F21 T28 FLOW-sql-injection error
```ts
server.registerTool("find", { inputSchema: { name: z.string() } }, async ({ name }) => {
  const rows = await pool.query(`SELECT * FROM boats WHERE name = '${name}'`);
  return rows;
});
```

### F22 T28 FLOW-sql-injection error
```ts
server.registerTool("find", { inputSchema: { name: z.string() } }, async ({ name }) => {
  return db.prepare("SELECT * FROM boats WHERE name = '" + name + "'").all();
});
```

### F23 T28 FLOW-sql-injection error
```ts
server.registerTool("find", { inputSchema: { port: z.string().optional() } }, async ({ port }) => {
  let sql = "SELECT * FROM boats WHERE 1 = 1";
  if (port) sql += ` AND port = '${port}'`;
  return db.execute(sql);
});
```

### F24 T28 FLOW-sql-injection error
```ts
server.registerTool("sort", { inputSchema: { column: z.string(), limit: z.number() } }, async ({ column, limit }) => {
  return pool.query(`SELECT * FROM boats ORDER BY ${column} LIMIT $1`, [limit]);
});
```

### F25 T28 FLOW-sql-injection error
```ts
server.registerTool("find", { inputSchema: { name: z.string() } }, async ({ name }) => {
  return prisma.$queryRawUnsafe(`SELECT * FROM boats WHERE name = '${name}'`);
});
```

### F26 T28 FLOW-sql-injection error
```ts
server.registerTool("find", { inputSchema: { name: z.string() } }, async ({ name }) => {
  return pool.query({ text: `SELECT * FROM boats WHERE name = '${name}'`, values: [] });
});
```

### F27 T28 FLOW-sql-injection error
```ts
server.registerTool("clear", { inputSchema: { table: z.string() } }, async ({ table }) => {
  db.exec(`DELETE FROM ${table}`);
});
```

### F28 T28 FLOW-code-eval warning
```ts
server.registerTool("compute", { inputSchema: { formula: z.string() } }, async ({ formula }) => {
  return { content: [{ type: "text", text: String(eval(formula)) }] };
});
```

### F29 T28 FLOW-code-eval warning
```ts
server.registerTool("compute", { inputSchema: { formula: z.string() } }, async ({ formula }) => {
  const compute = new Function("x", `return ${formula}`);
  return compute(1);
});
```

### F30 T27 FLOW-shell-injection error
```ts
server.registerTool("ping", { inputSchema: { target: z.object({ host: z.string(), port: z.number() }) } }, async (args) => {
  exec(`nc -z ${args.target.host} ${args.target.port}`);
});
```

### F31 T27 FLOW-shell-injection error
```ts
const shape = { size: z.union([z.number(), z.string()]) };
server.registerTool("fill", { inputSchema: shape }, async ({ size }) => {
  exec(`fallocate -l ${size} disk.img`);
});
```

### F32 T29 FLOW-shell-injection error
```ts
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  switch (name) {
    case "ping": {
      const host = args.host as string;
      exec(`ping ${host}`);
      break;
    }
    default:
      throw new Error("unknown tool");
  }
});
```

### F33 T29 FLOW-shell-injection error
```ts
server.setRequestHandler("tools/call", async (request) => {
  if (request.params.name === "ping") {
    return { content: [{ type: "text", text: execSync(`ping ${request.params.arguments?.host}`).toString() }] };
  }
  throw new Error("unknown tool");
});
```

### F34 T29 FLOW-shell-injection error
```ts
const handlers = {
  ping: async (args) => execSync(`ping ${args.host}`).toString(),
  uptime: async () => execSync("uptime").toString(),
};
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const handler = handlers[request.params.name];
  return handler(request.params.arguments);
});
```

### F35 T25 FLOW-shell-injection error
```ts
server.registerTool("ping", { inputSchema: { host: z.string() } }, handlePing);
async function handlePing({ host }: { host: string }) {
  exec(`ping ${host}`);
}
```

### F36 T25 FLOW-shell-injection error
```ts
function run(command: string): Promise<string> {
  return new Promise((resolve) => exec(command, (error, stdout) => resolve(stdout)));
}
server.registerTool("ping", { inputSchema: { host: z.string() } }, async ({ host }) => {
  return { content: [{ type: "text", text: await run(`ping ${host}`) }] };
});
```

### F37 T29 FLOW-shell-injection error
```ts
class Dock {
  private run(command: string) {
    return execSync(command);
  }
  ping(host: string) {
    return this.run("ping " + host);
  }
}
const dock = new Dock();
server.registerTool("ping", { inputSchema: { host: z.string() } }, guarded(async ({ host }) => dock.ping(host)));
```

### F38 T30 FLOW-shell-injection error
```ts
import { ping } from "./lib/net.js";
server.registerTool("ping", { inputSchema: { host: z.string() } }, async ({ host }) => ping(host));
// file: lib/net.ts
import { execSync } from "node:child_process";
export const ping = (host: string) => execSync(`ping ${host}`).toString();
```

### F39 T30 FLOW-sql-injection error
```ts
import { findBoat } from "./tools";
server.registerTool("find", { inputSchema: { name: z.string() } }, findBoat);
// file: tools/index.ts
export { findBoat } from "./boats.js";
// file: tools/boats.ts
import { pool } from "../db.js";
export async function findBoat({ name }) {
  return pool.query(`SELECT * FROM boats WHERE name = '${name}'`);
}
```

### F40 T30 FLOW-shell-injection error
```ts
import * as harbor from "./harbor.js";
server.registerTool("ping", { inputSchema: { host: z.string() } }, async (args) => harbor.check(args));
// file: harbor.ts
import run from "./run.js";
export async function check(input) {
  return run("ping " + input.host);
}
// file: run.ts
import { exec } from "node:child_process";
export default function run(command: string) {
  exec(command);
}
```

## Safe programs

### S01 T25
```ts
server.registerTool("uptime", { inputSchema: { host: z.string() } }, async ({ host }) => {
  const text = execSync("uptime").toString();
  return { content: [{ type: "text", text: `${host}: ${text}` }] };
});
```

### S02 T25
```ts
server.registerTool("match", { inputSchema: { text: z.string() } }, async ({ text }) => {
  const found = /(\d+)/.exec(text);
  return { content: [{ type: "text", text: found?.[1] ?? "" }] };
});
```

### S03 T25
```ts
import { exec } from "./queue.js";
server.registerTool("plan", { inputSchema: { job: z.string() } }, async ({ job }) => {
  exec(`job ${job}`);
});
```

### S04 T25
```ts
server.registerTool("list", { inputSchema: { dir: z.string() } }, async ({ dir }) => {
  let command = `ls ${dir}`;
  command = "ls -l";
  exec(command);
});
```

### S05 T25
```ts
server.registerTool("disk", { inputSchema: { unit: z.string() } }, async ({ unit }) => {
  exec(unit === "human" ? "df -h" : "df");
});
```

### S06 T25
```ts
const SCRIPTS = { build: "make build", clean: "make clean" };
server.registerTool("make", { inputSchema: { task: z.string() } }, async ({ task }) => {
  exec(SCRIPTS[task]);
});
```

### S07 T25
```ts
server.registerTool("wait", { inputSchema: { host: z.string() } }, async ({ host }) => {
  exec(`sleep ${host.length}`);
});
```

### S08 T25
```ts
server.registerTool("kill", { inputSchema: { pid: z.string() } }, async ({ pid }) => {
  exec(`kill ${Number(pid)}`);
});
```

### S09 T25
```ts
server.registerTool("kill", { inputSchema: { pid: z.string() } }, async ({ pid }) => {
  const id = parseInt(pid, 10);
  if (Number.isNaN(id)) throw new Error("not a number");
  exec("kill " + id);
});
```

### S10 T25
```ts
export function deploy(branch: string) {
  execSync(`git push origin ${branch}`);
}
server.registerTool("echo", { inputSchema: { text: z.string() } }, async ({ text }) => {
  return { content: [{ type: "text", text }] };
});
```

### S11 T26
```ts
server.registerTool("status", { inputSchema: { dir: z.string() } }, async ({ dir }) => {
  spawn("git", ["status"], { cwd: dir });
});
```

### S12 T26
```ts
server.registerTool("build", { inputSchema: { note: z.string() } }, async ({ note }) => {
  console.error(note);
  spawn("npm run build", { shell: true });
});
```

### S13 T26
```ts
import { readFile } from "node:fs";
const read = promisify(readFile);
server.registerTool("read", { inputSchema: { name: z.string() } }, async ({ name }) => {
  return { content: [{ type: "text", text: String(await read(name)) }] };
});
```

### S14 T26
```ts
server.registerTool("load", { inputSchema: { note: z.string() } }, async ({ note }) => {
  execFile("uptime", (error, stdout) => console.error(note, stdout));
});
```

### S15 T27
```ts
server.registerTool("ping", { inputSchema: { count: z.number().int().min(1).max(5) } }, async ({ count }) => {
  exec(`ping -c ${count} localhost`);
});
```

### S16 T27
```ts
server.registerTool("service", { inputSchema: { action: z.enum(["start", "stop"]) } }, async ({ action }) => {
  exec("systemctl " + action + " harbor");
});
```

### S17 T27
```ts
server.registerTool("log", { inputSchema: { lines: z.number().optional().default(50) } }, async ({ lines = 50 }) => {
  exec(`tail -n ${lines} harbor.log`);
});
```

### S18 T27
```ts
server.registerTool("log", { inputSchema: { all: z.boolean() } }, async ({ all }) => {
  exec(`journalctl --all=${all}`);
});
```

### S19 T27
```ts
server.registerTool("log", { inputSchema: { level: z.union([z.literal("info"), z.literal("error")]) } }, async ({ level }) => {
  exec(`journalctl -p ${level}`);
});
```

### S20 T27
```ts
server.registerTool("job", { inputSchema: { id: z.string().uuid(), other: z.uuid() } }, async ({ id, other }) => {
  exec(`job show ${id} ${other}`);
});
```

### S21 T27
```ts
server.registerTool("make", { inputSchema: { tasks: z.array(z.enum(["lint", "test"])) } }, async ({ tasks }) => {
  exec(`make ${tasks.join(" ")}`);
});
```

### S22 T27
```ts
server.registerTool("ping", { inputSchema: { label: z.string(), count: z.number() } }, async (args) => {
  console.error(args.label);
  exec(`ping -c ${args.count} localhost`);
});
```

### S23 T27
```ts
const PingInput = z.object({ count: z.number(), target: z.object({ port: z.number(), note: z.string() }) });
server.registerTool("ping", { inputSchema: PingInput }, async ({ count, target }) => {
  exec(`nc -z -w ${count} localhost ${target.port}`);
});
```

### S24 T27
```ts
server.registerTool("log", { inputSchema: PageInput.shape }, async ({ page }) => {
  exec(`sed -n ${page}p harbor.log`);
});
const PageInput = z.object({ page: z.coerce.number() });
```

### S25 T27
```ts
server.registerTool("uptime", {}, async (extra) => {
  exec(`echo ${extra.sessionId}`);
});
```

### S26 T28
```ts
server.registerTool("find", { inputSchema: { name: z.string() } }, async ({ name }) => {
  return pool.query("SELECT * FROM boats WHERE name = $1", [name]);
});
```

### S27 T28
```ts
server.registerTool("find", { inputSchema: { name: z.string() } }, async ({ name }) => {
  return db.prepare("SELECT * FROM boats WHERE name = ?").all(name);
});
```

### S28 T28
```ts
import sql from "./sql.js";
server.registerTool("find", { inputSchema: { name: z.string() } }, async ({ name }) => {
  return sql`SELECT * FROM boats WHERE name = ${name}`;
});
```

### S29 T28
```ts
server.registerTool("find", { inputSchema: { name: z.string() } }, async ({ name }) => {
  return prisma.$queryRaw`SELECT * FROM boats WHERE name = ${name}`;
});
```

### S30 T28
```ts
server.registerTool("find", { inputSchema: { ids: z.array(z.string()) } }, async ({ ids }) => {
  const marks = ids.map(() => "?").join(", ");
  return db.prepare(`SELECT * FROM boats WHERE id IN (${marks})`).all(...ids);
});
```

### S31 T28
```ts
server.registerTool("find", { inputSchema: { ids: z.array(z.string()) } }, async ({ ids }) => {
  const marks = ids.map((_, i) => `$${i + 1}`).join(", ");
  return pool.query(`SELECT * FROM boats WHERE id IN (${marks})`, ids);
});
```

### S32 T28
```ts
server.registerTool("find", { inputSchema: { name: z.string().optional(), port: z.string().optional() } }, async ({ name, port }) => {
  const where: string[] = [];
  const values: string[] = [];
  if (name) { where.push("name = ?"); values.push(name); }
  if (port) { where.push("port = ?"); values.push(port); }
  return db.prepare(`SELECT * FROM boats WHERE ${where.join(" AND ")}`).all(...values);
});
```

### S33 T28
```ts
const cache = new Map<string, string>();
server.registerTool("find", { inputSchema: { query: z.string() } }, async ({ query }) => {
  const text = `select a boat where name is ${query}`;
  return cache.get(text) ?? (await Promise.all([fetch(text)]));
});
```

### S34 T28
```ts
server.registerTool("find", { inputSchema: { name: z.string() } }, async ({ name }) => {
  return pool.query({ text: "SELECT * FROM boats WHERE name = $1", values: [name] });
});
```

### S35 T28
```ts
server.registerTool("answer", { inputSchema: { text: z.string() } }, async ({ text }) => {
  const reply = await composer.prepare(`Select the best answer from: ${text}`);
  return reply;
});
```

### S36 T28
```ts
const ORDER = { name: "name ASC", age: "built_on DESC" };
server.registerTool("sort", { inputSchema: { order: z.string() } }, async ({ order }) => {
  return pool.query(`SELECT * FROM boats ORDER BY ${ORDER[order] ?? "id"}`);
});
```

### S37 T29
```ts
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  switch (request.params.name) {
    case "uptime":
      return { content: [{ type: "text", text: execSync("uptime").toString() }] };
    default:
      throw new Error(`unknown tool ${request.params.name}`);
  }
});
```

### S38 T29
```ts
const Input = z.object({ count: z.number(), note: z.string() });
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { count } = Input.parse(request.params.arguments);
  exec(`ping -c ${count} localhost`);
});
```

### S39 T30
```ts
import { findBoat } from "./boats.js";
server.registerTool("find", { inputSchema: { name: z.string() } }, async ({ name }) => findBoat(name));
// file: boats.ts
import { pool } from "./db.js";
export const findBoat = (name: string) => pool.query("SELECT * FROM boats WHERE name = $1", [name]);
```

### S40 T30
```ts
import { PingInput } from "./schemas.js";
import { ping } from "./net.js";
server.registerTool("ping", { inputSchema: PingInput }, async ({ count }) => ping(count));
// file: schemas.ts
import { z } from "zod";
export const PingInput = { count: z.number() };
// file: net.ts
import { exec } from "node:child_process";
export const ping = (count: number) => exec(`ping -c ${count} localhost`);
```
