import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createAccounts } from "./atmail-prepare-proof.mjs";

test("creates three distinct synthetic bearer files with private permissions", async () => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "atmail-accounts-"));
  try {
    const handles = new Set();
    await createAccounts(directory, async (url, options) => {
      assert.equal(url, "http://127.0.0.1:2583/xrpc/com.atproto.server.createAccount");
      assert.equal(options.redirect, "error");
      const input = JSON.parse(options.body);
      assert.match(input.handle, /^atmail-(sender|recipient|third)\.pds-proof\.test$/);
      assert.match(input.email, /@example\.com$/);
      assert.ok(input.password.length >= 32);
      handles.add(input.handle);
      return Response.json({ did: `did:example:${handles.size}`, accessJwt: "synthetic-token" });
    });
    assert.equal(handles.size, 3);
    for (const role of ["sender", "recipient", "third"]) {
      const file = path.join(directory, `${role}.json`);
      assert.equal((await fs.stat(file)).mode & 0o777, 0o600);
      assert.equal(JSON.parse(await fs.readFile(file, "utf8")).accessJwt, "synthetic-token");
    }
    await assert.rejects(createAccounts(directory, async () => Response.json({did:"did:example:other",accessJwt:"synthetic-token"})));
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test("account failures do not expose response data", async () => {
  await assert.rejects(createAccounts(os.tmpdir(), async () => new Response("private-token", {status:500})), /^Error: createAccount failed with HTTP 500$/);
  await assert.rejects(createAccounts(os.tmpdir(), async () => Response.json({did:"did:example:missing-token"})), /^Error: invalid synthetic account response$/);
});
