// Multi-account version of repo-delta.mjs: the same upstream signed repo and MAC path.
import { createServer } from 'node:http';
import { P256Keypair } from '@atproto/crypto';
import { cidForRawBytes } from '@atproto/lex-data';
import { lexParse, lexStringify } from '@atproto/lex-json';
import { RepoCommit, createCommitMacHeaders, createSpaceCredential, decapsulate,
  parseMacRequest, serializeRecord, writeRepoStar } from '@atproto/space';

const source = process.argv[2];
const latency = Number(process.argv[3]);
const slow = Number(process.argv[4]);
const tail = Number(process.argv[5]);
const issuer = await P256Keypair.create();
const kem = await P256Keypair.create();
const accounts = new Map();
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
    const data = lexParse(await (await fetch(`${source}/mailbox?did=${did}`)).text());
    const a = { did, space: `at:space/${did}/email.atmos.mailbox/primary`, revision: 0, records: [], ops: [], blobs: new Map() };
    for (const [cid, raw] of Object.entries(data.blobs)) a.blobs.set(cid, Buffer.from(raw, 'base64'));
    await publish(a, data.records);
    return a;
  })());
  return accounts.get(did);
}
const server = createServer(async (req, res) => {
  const { pathname, searchParams: q } = new URL(req.url, 'http://localhost');
  const send = (body, headers = {}, status = 200) => {
    const data = Buffer.isBuffer(body) ? body : Buffer.from(lexStringify(body));
    res.writeHead(status, { 'content-length': data.length, ...headers }); res.end(data);
  };
  try {
    await new Promise(resolve => setTimeout(resolve, draw() < tail ? slow : latency));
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
      a.updates = (a.updates ?? Promise.resolve()).then(() => publish(a, additions));
      await a.updates;
      const results = additions.map(w => {
        const record = a.records.find(r => r.collection === w.collection && r.rkey === w.rkey);
        return { $type: 'com.atproto.space.applyWrites#createResult', uri: `${a.space}/${a.did}/${w.collection}/${w.rkey}`, cid: record.cid.toString() };
      });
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
      const raw = a.blobs.get(q.get('cid'));
      return raw ? send(raw, { 'content-type': 'message/rfc822' }) : send({ error: 'BlobNotFound' }, {}, 404);
    }
    const head = a.head;
    const mac = parseMacRequest(req.headers['accept-signature'], 'atproto-space-commit');
    const headers = createCommitMacHeaders(head.commit, { ...mac, sharedSecret: decapsulate(kem, mac.keyShare) }).headers;
    if (pathname.endsWith('.getLatestCommit')) return send({ commit: head.commit }, headers);
    if (pathname.endsWith('.getRepo')) return send(head.archive, { ...headers, 'content-type': 'application/octet-stream' });
    if (pathname.endsWith('.listRepoOps')) {
      const ops = a.ops.filter(op => op.rev > q.get('since'));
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
  }
});
server.listen(0, '127.0.0.1', () => console.log(JSON.stringify({ origin: `http://127.0.0.1:${server.address().port}` })));
