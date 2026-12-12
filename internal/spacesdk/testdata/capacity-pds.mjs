// Multi-account version of repo-delta.mjs: the same upstream signed repo and MAC path.
import { createServer } from 'node:http';
import { monitorEventLoopDelay } from 'node:perf_hooks';
import { P256Keypair } from '@atproto/crypto';
import { cidForRawBytes } from '@atproto/lex-data';
import { lexParse, lexStringify } from '@atproto/lex-json';
import { RepoCommit, createCommitMacHeaders, createRecordMacHeaders, createSpaceCredential, decapsulate,
  parseMacRequest, serializeRecord, writeRepoStar } from '@atproto/space';

const source = process.argv[2];
const latency = Number(process.argv[3]);
const slow = Number(process.argv[4]);
const tail = Number(process.argv[5]);
let delayEnabled = process.argv[7] !== 'true';
const issuer = await P256Keypair.create();
const kem = await P256Keypair.create();
const accounts = new Map();
// Seed bodies do not depend on the DID. The source has at most two mailbox sizes.
const blobSeeds = new Map();
// Charge generated archives at eight times their size for decoded records and ops.
// In-flight responses hold their own references; only this idle cache is retained.
const cacheLimitBytes = Number(process.env.COMAIL_CAPACITY_PDS_CACHE_BYTES ?? 64 * 1024 * 1024);
if (!Number.isSafeInteger(cacheLimitBytes) || cacheLimitBytes < 0) throw new Error('invalid fixture cache limit');
const cache = new Map();
let cacheBytes = 0;
let regenerations = 0;
function cacheMailbox(a) {
  const previous = cache.get(a.did);
  if (previous) { cacheBytes -= previous.bytes; cache.delete(a.did); }
  const bytes = a.head.archive.length * 8 + [...a.blobs.values()].reduce((sum, raw) => sum + raw.length * 2, 0);
  if (bytes <= cacheLimitBytes) { cache.set(a.did, { mailbox: a, bytes }); cacheBytes += bytes; }
  while (cacheBytes > cacheLimitBytes) {
    const [did, entry] = cache.entries().next().value;
    cache.delete(did); cacheBytes -= entry.bytes;
  }
}
const loopDelay = monitorEventLoopDelay({ resolution: 20 });
loopDelay.enable();
const usage = { requests: 0, active: 0, maxActive: 0, serviceSeconds: 0, routes: {} };
let cpuStart;
let random = Number(process.argv[6]) >>> 0;
function draw() { random = (Math.imul(random, 1664525) + 1013904223) >>> 0; return random / 4294967296; }
async function publish(a, additions) {
  let value = 2000000000000000000n + BigInt(a.revision++);
  let rev = '';
  for (let i = 0; i < 13; i++) { rev = '234567abcdefghijklmnopqrstuvwxyz'[Number(value % 32n)] + rev; value /= 32n; }
  const ops = [];
  const records = [...a.records];
  for (const r of additions) {
    const record = { ...await serializeRecord(r.collection, r.rkey, r.value), value: r.value };
    records.push(record);
    ops.push({ rev, collection: r.collection, rkey: r.rkey, cid: record.cid.toString(), prev: null, value: r.value });
  }
  const sorted = records.toSorted((x,y) => `${x.collection}/${x.rkey}` < `${y.collection}/${y.rkey}` ? -1 : 1);
  const commit = RepoCommit.fromRecords(sorted).toCommit({ repo: a.did, space: a.space, rev });
  const chunks = [];
  for await (const chunk of writeRepoStar(commit, sorted)) chunks.push(chunk);
  a.records = records; a.ops.push(...ops);
  a.head = { commit, archive: Buffer.concat(chunks) };
}
async function account(did) {
  if (!accounts.has(did)) accounts.set(did, (async () => {
    const a = { did, space: `at:space/${did}/email.atmos.mailbox/primary`, additions: [], blobs: new Map() };
    await mailbox(a);
    return a;
  })());
  return accounts.get(did);
}
async function mailbox(a) {
  if (a.loading) return a.loading;
  const cached = cache.get(a.did);
  if (cached) { cache.delete(a.did); cache.set(a.did, cached); return cached.mailbox; }
  a.loading = (async () => {
    const response = await fetch(`${source}/mailbox?did=${a.did}`);
    if (!response.ok) throw new Error('unknown synthetic account');
    const data = lexParse(await response.text());
    const size = Object.keys(data.blobs).length;
    if (!blobSeeds.has(size)) blobSeeds.set(size, new Map(Object.entries(data.blobs).map(([cid, raw]) => [cid, Buffer.from(raw, 'base64')])));
    a.seedBlobs = blobSeeds.get(size);
    const generated = { did: a.did, space: a.space, revision: 0, records: [], ops: [], blobs: a.seedBlobs };
    await publish(generated, data.records);
    // Keep real writes, not copies of the deterministic initial mailbox.
    for (const additions of a.additions) await publish(generated, additions);
    a.commit = generated.head.commit;
    cacheMailbox(generated);
    regenerations++;
    return generated;
  })().finally(() => { a.loading = undefined; });
  return a.loading;
}
const server = createServer(async (req, res) => {
  const { pathname, searchParams: q } = new URL(req.url, 'http://localhost');
  const send = (body, headers = {}, status = 200) => {
    const data = Buffer.isBuffer(body) ? body : Buffer.from(lexStringify(body));
    res.writeHead(status, { 'content-length': data.length, ...headers }); res.end(data);
  };
  if (pathname === '/fixture/stats') return send({ ...usage, peakRSS: process.resourceUsage().maxRSS * 1024, accounts: accounts.size, rss: process.memoryUsage().rss,
    heapUsed: process.memoryUsage().heapUsed, cacheLimitBytes, cacheBytes, cacheAccounts: cache.size, regenerations,
    cpu: process.cpuUsage(), measuredCPU: process.cpuUsage(cpuStart), loopP95Ms: loopDelay.percentile(95) / 1e6, loopMaxMs: loopDelay.max / 1e6 });
  if (pathname === '/fixture/start') {
    delayEnabled = true; loopDelay.reset(); cpuStart = process.cpuUsage();
    Object.assign(usage, { requests: 0, active: 0, maxActive: 0, serviceSeconds: 0, routes: {} });
    return send({ ready: true });
  }
  usage.requests++; usage.active++; usage.maxActive = Math.max(usage.maxActive, usage.active);
  usage.routes[pathname] = (usage.routes[pathname] ?? 0) + 1;
  let serviceStart;
  try {
    if (delayEnabled) await new Promise(resolve => setTimeout(resolve, draw() < tail ? slow : latency));
    serviceStart = performance.now();
    if (pathname.endsWith('.uploadBlob')) {
      const a = await account(req.headers['x-capacity-member']);
      const chunks = []; for await (const chunk of req) chunks.push(chunk);
      const raw = Buffer.concat(chunks); const ref = await cidForRawBytes(raw);
      a.blobs.set(ref.toString(), raw);
      return send({ blob: { $type: 'blob', ref, mimeType: 'message/rfc822', size: raw.length } });
    }
    if (pathname.endsWith('.applyWrites')) {
      const chunks = []; for await (const chunk of req) chunks.push(chunk);
      const input = lexParse(Buffer.concat(chunks).toString());
      const a = await account(req.headers['x-capacity-member']);
      if (input.repo !== a.did || input.space !== a.space || input.validate !== false) throw new Error('wrong write target');
      const additions = input.writes.map(w => {
        if (w.$type !== 'com.atproto.space.applyWrites#create') throw new Error('wrong write');
        return { collection: w.collection, rkey: w.rkey, value: w.value };
      });
      a.updates = (a.updates ?? Promise.resolve()).then(async () => {
        const generated = await mailbox(a);
        // Readers must not rebuild an evicted mailbox midway through a write.
        a.loading = (async () => {
          await publish(generated, additions);
          a.additions.push(additions);
          a.commit = generated.head.commit;
          cacheMailbox(generated);
          return generated;
        })().finally(() => { a.loading = undefined; });
        await a.loading;
        return additions.map(w => {
          const record = generated.records.find(r => r.collection === w.collection && r.rkey === w.rkey);
          return { $type: 'com.atproto.space.applyWrites#createResult', uri: `${a.space}/${a.did}/${w.collection}/${w.rkey}`, cid: record.cid.toString() };
        });
      });
      const results = await a.updates;
      return send({ results });
    }
    if (pathname.startsWith('/did:plc:')) {
      const did = pathname.slice(1);
      return send({ id: did, verificationMethod: [
        { id: `${did}#atproto`, type: 'Multikey', controller: did, publicKeyMultibase: issuer.did().slice('did:key:'.length) },
        { id: `${did}#atproto_kem`, type: 'Multikey', controller: did, publicKeyMultibase: kem.did().slice('did:key:'.length) },
      ], service: [{ id: '#atproto_pds', type: 'AtprotoPersonalDataServer', serviceEndpoint: `http://127.0.0.1:${server.address().port}` }] });
    }
    if (pathname.endsWith('.authorizeSpaceSync')) {
      const chunks = []; for await (const chunk of req) chunks.push(chunk);
      const input = JSON.parse(Buffer.concat(chunks));
      const did = input.space.split('/')[1];
      const a = await account(did);
      if (input.delegationToken !== 'synthetic' || input.space !== a.space) throw new Error('wrong delegation');
      return send({ credential: await createSpaceCredential({ iss: did, sub: a.space, keyId: input.credentialKey, keypair: issuer }) });
    }
    const a = await account(q.get('repo'));
    if (q.get('space') !== a.space || req.method !== 'GET') throw new Error('wrong target');
    if (pathname.endsWith('.getBlob')) {
      const raw = a.blobs.get(q.get('cid')) ?? a.seedBlobs.get(q.get('cid'));
      return raw ? send(raw, { 'content-type': 'message/rfc822' }) : send({ error: 'BlobNotFound' }, {}, 404);
    }
    if (pathname.endsWith('.getRecord')) {
      const record = (await mailbox(a)).records.find(r => r.collection === q.get('collection') && r.rkey === q.get('rkey'));
      if (!record) return send({ error: 'RecordNotFound' }, {}, 404);
      const uri = `${a.space}/${a.did}/${record.collection}/${record.rkey}`;
      const mac = parseMacRequest(req.headers['accept-signature'], 'atproto-space-record');
      const headers = createRecordMacHeaders(uri, record.cid, { ...mac, sharedSecret: decapsulate(kem, mac.keyShare) }).headers;
      return send({ uri, cid: record.cid.toString(), value: record.value }, headers);
    }
    // A current-commit check needs no archive or decoded seed records.
    const generated = pathname.endsWith('.getLatestCommit') && a.commit ? undefined : await mailbox(a);
    const head = generated?.head ?? { commit: a.commit };
    const mac = parseMacRequest(req.headers['accept-signature'], 'atproto-space-commit');
    const headers = createCommitMacHeaders(head.commit, { ...mac, sharedSecret: decapsulate(kem, mac.keyShare) }).headers;
    if (pathname.endsWith('.getLatestCommit')) return send({ commit: head.commit }, headers);
    if (pathname.endsWith('.getRepo')) return send(head.archive, { ...headers, 'content-type': 'application/octet-stream' });
    if (pathname.endsWith('.listRepoOps')) {
      const ops = generated.ops.filter(op => op.rev > q.get('since'));
      const start = Number(q.get('cursor')?.split('/')[1] ?? -1) + 1;
      const limit = Number(q.get('limit'));
      const page = ops.slice(start, start + limit);
      const cursor = start + limit < ops.length ? `${head.commit.rev}/${start + limit - 1}` : undefined;
      return send({ ops: page, cursor, commit: head.commit }, headers);
    }
    throw new Error('wrong endpoint');
  } catch {
    if (!res.headersSent) send({ error: 'SyntheticFixtureFailure' }, {}, 500);
    else res.destroy();
  } finally {
    usage.active--;
    if (serviceStart !== undefined) usage.serviceSeconds += (performance.now() - serviceStart) / 1000;
  }
});
server.listen(0, '127.0.0.1', () => console.log(JSON.stringify({ origin: `http://127.0.0.1:${server.address().port}` })));
