import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";

export async function createAccounts(directory, request = fetch) {
  for (const role of ["sender", "recipient", "third"]) {
    const response = await request("http://127.0.0.1:2583/xrpc/com.atproto.server.createAccount", {
      method: "POST",
      redirect: "error",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        handle: `atmail-${role}.pds-proof.test`,
        email: `atmail-${role}@example.com`,
        password: crypto.randomBytes(32).toString("hex"),
      }),
    });
    if (!response.ok) throw new Error(`createAccount failed with HTTP ${response.status}`);
    const account = await response.json();
    if (typeof account.did !== "string" || !account.did || typeof account.accessJwt !== "string" || !account.accessJwt) {
      throw new Error("invalid synthetic account response");
    }
    await fs.writeFile(path.join(directory, `${role}.json`), JSON.stringify(account), { mode: 0o600, flag: "wx" });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    if (!process.argv[2] || process.argv.length !== 3) throw new Error("account directory required");
    await createAccounts(process.argv[2]);
  } catch {
    console.error("Atmail synthetic account preparation failed");
    process.exitCode = 1;
  }
}
