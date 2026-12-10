import assert from "node:assert/strict";
import fs from "node:fs/promises";
import { registerHooks } from "node:module";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";

test("PLC mock resolves both image layouts and keeps accounts separate without sockets", async () => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "atmail-plc-"));
  const pds = path.join(directory, "node_modules/@atproto/pds");
  const plc = path.join(pds, "node_modules/@did-plc/lib");
  const library = path.join(plc, "index.mjs");
  const originalEntry = process.env.PDS_PROOF_SERVICE_ENTRY;
  let layout;
  const hooks = registerHooks({
    resolve(specifier, context, next) {
      if (specifier === "node:http") {
        return { shortCircuit: true, url: "data:text/javascript," + encodeURIComponent(`
          export default { createServer(handler) {
            globalThis.atmailPLCHandler = handler;
            return { listen(port) { if (port !== 3001) throw new Error('wrong PLC port'); } };
          } };
        `) };
      }
      if (specifier === "/app/node_modules/@did-plc/lib/dist/index.js" && layout === "legacy") {
        return { shortCircuit: true, url: pathToFileURL(library).href };
      }
      return next(specifier, context);
    },
  });
  try {
    await fs.mkdir(plc, { recursive: true });
    await fs.writeFile(path.join(pds, "package.json"), JSON.stringify({name:"@atproto/pds",main:"index.cjs"}));
    await fs.writeFile(path.join(pds, "index.cjs"), "");
    await fs.writeFile(path.join(plc, "package.json"), JSON.stringify({name:"@did-plc/lib",main:"index.mjs"}));
    await fs.writeFile(library, `
      export const didForCreateOp = async op => op.did;
      export const normalizeOp = op => op;
      export const formatDidDoc = ({did, ...rest}) => ({id:did, ...rest});
    `);
    for (layout of ["legacy", "service"]) {
      if (layout === "service") process.env.PDS_PROOF_SERVICE_ENTRY = path.join(directory, "index.ts");
      else delete process.env.PDS_PROOF_SERVICE_ENTRY;
      await import(`./official-spaces-alpha-plc-mock.mjs?layout=${layout}`);
      const request = async (method, url, operation) => {
        let status, body;
        await globalThis.atmailPLCHandler({method,url, async *[Symbol.asyncIterator]() { yield Buffer.from(JSON.stringify(operation)); }}, {
          writeHead(value) { status = value; },
          end(value) { body = JSON.parse(value); },
        });
        return {status,body};
      };
      assert.equal((await request("GET", "/_health")).status, 200);
      for (const name of ["sender", "recipient", "third"]) {
        const did = `did:plc:${name}`;
        assert.equal((await request("GET", `/${did}`)).status, 404);
        assert.equal((await request("POST", `/${did}`, {did,marker:name})).status, 200);
        assert.deepEqual((await request("GET", `/${did}`)).body, {id:did,marker:name});
        assert.equal((await request("POST", `/${did}`, {did})).status, 400);
      }
    }
  } finally {
    hooks.deregister();
    delete globalThis.atmailPLCHandler;
    if (originalEntry === undefined) delete process.env.PDS_PROOF_SERVICE_ENTRY;
    else process.env.PDS_PROOF_SERVICE_ENTRY = originalEntry;
    await fs.rm(directory, { recursive:true, force:true });
  }
});
