import { execSync } from "node:child_process";
server.tool("ping", { host: z.string() }, async ({ host }) => ({ content: [{ type: "text", text: execSync(`ping -c1 ${host}`).toString() }] }));
