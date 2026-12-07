import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { P256Keypair } from '@atproto/crypto';
import { lexParse, lexStringify } from '@atproto/lex-json';
import { RepoCommit, createCommitMacHeaders, createRecordMacHeaders, createSpaceCredential,
  decapsulate, parseMacRequest, serializeRecord, writeRepoStar } from '@atproto/space';

const repo = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa';
const space = `at:space/${repo}/email.atmos.mailbox/primary`;
const collection = 'email.atmos.message';
const baseRev = '3m3jn2yc3pk2a';
const rev = '3m3jn2yc3pk2b';
const nextRev = '3m3jn2yc3pk2c';
const issuer = await P256Keypair.create();
const kem = await P256Keypair.create();
const count = Number(process.argv[2]);
const record = async (rkey, text) => ({
  ...await serializeRecord(collection, rkey, { $type: collection, text }),
  value: { $type: collection, text },
});

// The inventory test supplies records built by the Go mailbox constructors.
// The existing delta cases keep their original text-only records.
const mailbox = process.argv[3] ? lexParse(readFileSync(process.argv[3], 'utf8')) : null;
const blobs = new Map(Object.entries(mailbox?.blobs ?? {}).map(([cid, data]) => [cid, Buffer.from(data, 'base64')]));
const initial = mailbox
  ? await Promise.all(mailbox.records.map(async ({ collection, rkey, value }) => ({
    ...await serializeRecord(collection, rkey, value), value,
  })))
  : await Promise.all(Array.from({ length: count }, (_, i) =>
    record(`record-${String(i).padStart(57, '0')}`, 'x'.repeat(730))));
const base = await snapshot(baseRev, initial);
const added = await record('new', 'new message');
const updated = await record(initial[0].rkey, 'updated message');
const wide = await record('wide', 'x'.repeat(17500));
const update = op(updated, initial[0]);
const remove = op(null, initial[1]);
const create = op(added);
const normal = await snapshot(rev, [added, updated, ...initial.slice(2)]);
const moved = await snapshot(nextRev, [added, ...initial]);
const appended = count > 100 ? await snapshot(rev, [added, ...initial]) : normal;
const extras = await Promise.all(Array.from({ length: 101 }, (_, i) => record(`split-${String(i).padStart(3, '0')}`, 'synthetic')));
const splitOps = [update, remove, ...extras.map(value => op(value)), create];
const split = await snapshot(rev, [added, updated, ...initial.slice(2), ...extras]);

function op(current, prev) {
  return { rev, collection, rkey: (current ?? prev).rkey, cid: current?.cid.toString() ?? null,
    prev: prev?.cid.toString() ?? null, value: current?.value };
}

async function snapshot(rev, records) {
  records = records.toSorted((a, b) => `${a.collection}/${a.rkey}` < `${b.collection}/${b.rkey}` ? -1 : 1);
  const commit = RepoCommit.fromRecords(records).toCommit({ repo, space, rev });
  const chunks = [];
  for await (const chunk of writeRepoStar(commit, records)) chunks.push(chunk);
  return { commit, archive: Buffer.concat(chunks) };
}

let mode = 'base';
let head = base;
let stats = {};
const server = createServer(async (request, response) => {
  const { pathname, searchParams: query } = new URL(request.url, 'http://localhost');
  function send(body, headers = {}, status = 200) {
    const data = Buffer.isBuffer(body) ? body : Buffer.from(lexStringify(body));
    response.writeHead(status, { ...headers, 'content-length': data.length });
    response.end(data);
    return data.length;
  }
  try {
    if (mailbox && pathname === `/${repo}`) {
      const origin = `http://127.0.0.1:${server.address().port}`;
      return send({ id: repo, verificationMethod: [
        { id: `${repo}#atproto`, type: 'Multikey', controller: repo, publicKeyMultibase: issuer.did().slice('did:key:'.length) },
        { id: `${repo}#atproto_kem`, type: 'Multikey', controller: repo, publicKeyMultibase: kem.did().slice('did:key:'.length) },
      ], service: [{ id: '#atproto_pds', type: 'AtprotoPersonalDataServer', serviceEndpoint: origin }] });
    }
    if (pathname === '/fixture') {
      if (request.method === 'POST') {
        mode = query.get('mode');
        head = { base, split, 'bad-mac': split, append: appended, chained: moved }[mode] ?? normal;
        stats = { latest: 0, repos: 0, ops: 0, records: 0, bytes: 0 };
      }
      return send(stats);
    }
    if (pathname === '/xrpc/com.atproto.space.authorizeSpaceSync') {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      const input = JSON.parse(Buffer.concat(chunks));
      // A test can make the exchange refuse with the body it names after "refuse:".
      if (input.space === space && input.delegationToken.startsWith('refuse:')) {
        return send(Buffer.from(input.delegationToken.slice('refuse:'.length)), { 'content-type': 'application/json' }, 400);
      }
      if (input.space !== space || input.delegationToken !== 'synthetic') throw new Error('wrong delegation');
      return send({ credential: await createSpaceCredential({ iss: repo, sub: space, keyId: input.credentialKey, keypair: issuer }) });
    }
    if (query.get('repo') !== repo || query.get('space') !== space || request.method !== 'GET') throw new Error('wrong target');
    if (mailbox && pathname === '/xrpc/com.atproto.space.getBlob') {
      const raw = blobs.get(query.get('cid'));
      if (!raw) return send({ error: 'BlobNotFound' }, {}, 404);
      return send(raw, { 'content-type': 'message/rfc822' });
    }
    if (pathname === '/xrpc/com.atproto.space.getRecord') {
      stats.records++;
      if (query.get('collection') !== collection || query.get('rkey') !== added.rkey) throw new Error('wrong record');
      const mac = parseMacRequest(request.headers['accept-signature'], 'atproto-space-record');
      const value = mode === 'wrong-fetched-cid' ? updated : added;
      const uri = `${space}/${repo}/${collection}/${added.rkey}`;
      const headers = createRecordMacHeaders(uri, value.cid, { ...mac, sharedSecret: decapsulate(kem, mac.keyShare) }).headers;
      stats.bytes += send({ uri, cid: value.cid.toString(), value: value.value }, headers);
      if (mode === 'moved-during-value') head = moved;
      return;
    }
    const mac = parseMacRequest(request.headers['accept-signature'], 'atproto-space-commit');
    const commit = mode === 'wrong-target' && pathname.endsWith('.listRepoOps')
      ? { ...head.commit, repo: 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb' } : head.commit;
    const headers = createCommitMacHeaders(commit, { ...mac, sharedSecret: decapsulate(kem, mac.keyShare) }).headers;
    switch (pathname) {
      case '/xrpc/com.atproto.space.getLatestCommit':
        stats.latest++;
        stats.bytes += send({ commit }, headers);
        return;
      case '/xrpc/com.atproto.space.getRepo':
        stats.repos++;
        stats.bytes += send(head.archive, { ...headers, 'content-type': 'application/octet-stream' });
        return;
      case '/xrpc/com.atproto.space.listRepoOps': {
        stats.ops++;
        if (query.get('since') !== (mode === 'chained' ? rev : baseRev)) throw new Error('wrong delta base');
        if (mode === 'revoked') return send({ error: 'CredentialRevoked' }, {}, 403);
        if (mode === 'unsupported') return send({ error: 'MethodNotImplemented' }, {}, 501);
        const limit = Number(query.get('limit'));
        const cursor = query.get('cursor');
        const start = cursor ? Number(cursor.split('/')[1]) + 1 : 0;
        let ops = head === split ? splitOps : mode === 'append' ? [create] : [update, remove, create];
        if (mode === 'chained') ops = [op(initial[0], updated), op(initial[1])].map(entry => ({ ...entry, rev: nextRev }));
        if (mode === 'gap') ops = [create];
        if (['missing', 'moved-during-value', 'wrong-fetched-cid'].includes(mode)) ops = [update, remove, { ...create, value: undefined }];
        if (mode === 'wrong-path') ops = [update, remove, { ...create, rkey: '../new' }];
        if (mode === 'wrong-prev') ops = [{ ...update, prev: create.cid }, remove, create];
        if (mode === 'wrong-rev') ops = [update, { ...remove, rev: baseRev }, create];
        if (mode === 'wrong-cid') ops = [update, remove, { ...create, cid: 'bad' }];
        if (mode === 'wrong-value') ops = [update, remove, { ...create, value: updated.value }];
        if (mode === 'page-count') ops = Array(limit + 1).fill(create);
        if (mode === 'page-bytes') ops = [{ ...create, value: { $type: collection, text: 'x'.repeat(2 << 20) } }];
        if (mode === 'page-budget') ops = Array.from({ length: 5000 }, (_, i) => ({
          ...create, rkey: `extra-${i}`, value: undefined,
        }));
        if (mode === 'byte-budget') ops = Array.from({ length: 1200 }, (_, i) => ({
          ...op(wide), rkey: `extra-${i}`,
        }));
        const page = mode === 'page-count' ? ops : ops.slice(start, start + limit);
        const next = mode === 'cursor' ? `${rev}/9` : page.length === limit ? `${rev}/${start + limit - 1}` : undefined;
        if (mode === 'bad-mac' && cursor) headers.signature = '';
        stats.bytes += send({ ops: page, cursor: next, commit }, headers);
        if (mode === 'moved') head = moved;
        return;
      }
      default:
        throw new Error('wrong endpoint');
    }
  } catch (err) {
    console.error(err);
    if (!response.headersSent) send({ error: 'FixtureError' }, {}, 500);
    else response.destroy();
  }
});
server.listen(0, '127.0.0.1', () => {
  console.log(JSON.stringify({ origin: `http://127.0.0.1:${server.address().port}`, issuer: issuer.did(), kem: kem.did() }));
});
