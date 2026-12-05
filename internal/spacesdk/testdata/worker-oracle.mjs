// Test oracle for the SDK worker tests. It plays the space host for two
// synthetic accounts: it builds fixed records, answers MAC requests, and
// reports the output the worker must return. One JSON request per stdin line,
// one JSON reply per stdout line.
import { createHash } from 'node:crypto';
import { createInterface } from 'node:readline';
import { P256Keypair } from '@atproto/crypto';
import { encode } from '@atproto/lex-cbor';
import { cidForCbor } from '@atproto/lex-data';
import { lexParse, lexStringify } from '@atproto/lex-json';
import { COMMIT_MAC_PROFILE, RECORD_MAC_PROFILE, RepoCommit, createCommitMacHeaders,
  createRecordMacHeaders, createSpaceCredential, decapsulate, encapsulate, formatMacRequest,
  parseMacRequest, serializeRecord, writeRepoStar } from '@atproto/space';
import * as legacy from '@comail/space-legacy';
import { cidForCbor as legacyCidForCbor } from '../legacy/node_modules/@atproto/lex-data/dist/index.js';

const b64 = value => Buffer.from(value).toString('base64');
const seed = label => createHash('sha256').update(label).digest();
const collection = 'email.atmos.message';
const rev = '3m3jn2yc3pk2b';
const now = Date.UTC(2026, 10, 1);

async function account(name, letter) {
  const repo = `did:plc:${letter.repeat(24)}`;
  const space = `at:space/${repo}/email.atmos.mailbox/primary`;
  const signing = await P256Keypair.import(seed(`${name}-signing`));
  const issuer = await P256Keypair.import(seed(`${name}-issuer`));
  const kem = await P256Keypair.import(seed(`${name}-kem`));
  const records = await Promise.all([0, 1, 2].map(async i => {
    const value = { $type: collection, text: `${name} message ${i}` };
    return { ...await serializeRecord(collection, `${name}-${i}`, value), value };
  }));
  const sorted = records.toSorted((a, b) => a.rkey < b.rkey ? -1 : 1);
  const commit = RepoCommit.fromRecords(sorted).toCommit({ repo, space, rev });
  const chunks = [];
  for await (const chunk of writeRepoStar(commit, sorted)) chunks.push(chunk);
  const savedNow = Date.now;
  Date.now = () => now;
  const token = await createSpaceCredential({ iss: repo, sub: space, keyId: signing.did(), keypair: issuer });
  Date.now = savedNow;

  const legacyRecords = await Promise.all([0, 1].map(i =>
    legacy.serializeRecord(collection, `${name}-legacy-${i}`, { $type: collection, text: `${name} legacy ${i}` })));
  const legacySigner = await P256Keypair.import(seed(`${name}-legacy`));
  const legacyCommit = await legacy.RepoCommit.fromRecords(legacyRecords)
    .sign({ space, author: repo, rev }, legacySigner);
  const car = [];
  for await (const chunk of legacy.serializeRepo(legacyCommit, legacyRecords)) car.push(chunk);
  return {
    name, repo, space, signing, issuer, kem, records: sorted, commit, star: Buffer.concat(chunks),
    token, legacySigner, legacyCommit, legacyCar: Buffer.concat(car),
  };
}

// DAG-CBOR built by hand, because the encoders refuse these keys. Keys are in
// canonical order: text, $type, __proto__, constructor.
const cborText = text => {
  const bytes = Buffer.from(text);
  return Buffer.concat([Buffer.from([0x60 | bytes.length]), bytes]);
};
const cborMap = entries => Buffer.concat([Buffer.from([0xa0 | entries.length]), ...entries.flat()]);
const hostileCbor = cborMap([
  [cborText('text'), cborText('x')],
  [cborText('$type'), cborText(collection)],
  [cborText('__proto__'), cborMap([[cborText('cursor'), cborText('poisoned')]])],
  [cborText('constructor'), cborMap([[cborText('prototype'), cborMap([[cborText('cursor'), cborText('poisoned')]])]])],
]);

const accounts = { a: await account('alice', 'a'), b: await account('bob', 'b') };

const wireCommit = commit => ({ ...commit, data: b64(commit.data) });
const starCID = async commit => (await cidForCbor(encode({ $type: 'atproto-space-repo', ...commit }))).toString();
const recordOut = record => ({ collection: record.collection, rkey: record.rkey, cid: record.cid.toString(), value: b64(encode(record.value)) });

function describe(acct) {
  return {
    repo: acct.repo, space: acct.space, key: b64(seed(`${acct.name}-signing`)),
    signingDID: acct.signing.did(), issuerDID: acct.issuer.did(), kemDID: acct.kem.did(),
    token: acct.token, now: now + 1000,
    legacyCommit: lexStringify(acct.legacyCommit), legacySigningKey: acct.legacySigner.did(),
    legacyCar: b64(acct.legacyCar),
  };
}

// The body and expected worker output for one read, keyed by the MAC request.
async function respond({ account: id, kind, acceptSignature, variant = '' }) {
  const acct = accounts[id];
  const other = accounts[id === 'a' ? 'b' : 'a'];
  const profile = kind === 'record' ? RECORD_MAC_PROFILE : COMMIT_MAC_PROFILE;
  const mac = parseMacRequest(acceptSignature, profile);
  const sharedSecret = decapsulate(variant === 'wrong-kem' ? other.kem : acct.kem, mac.keyShare);
  let commit = acct.commit;
  if (variant === 'other-commit') commit = other.commit;
  const macCommit = variant === 'mac-other-repo' ? other.commit : commit;
  let headers, body, expected;
  switch (kind) {
    case 'commit':
      headers = createCommitMacHeaders(macCommit, { ...mac, sharedSecret }).headers;
      body = lexStringify({ commit });
      expected = wireCommit(commit);
      break;
    case 'repoOps': {
      headers = createCommitMacHeaders(macCommit, { ...mac, sharedSecret }).headers;
      const ops = acct.records.map(r => ({ rev, collection, rkey: r.rkey, cid: r.cid.toString(), prev: null, value: r.value }));
      if (variant === 'proto') {
        // Hostile JSON: own __proto__ and constructor keys, and no cursor.
        body = `{"commit":${lexStringify(commit)},"ops":[],"__proto__":{"cursor":"poisoned","ops":"poisoned"},"constructor":{"prototype":{"cursor":"poisoned"}}}`;
        expected = null;
        break;
      }
      body = lexStringify({ commit, ops });
      expected = { commit: wireCommit(commit), commitCID: await starCID(commit),
        ops: ops.map(({ value, ...op }) => ({ ...op, value: b64(encode(value)) })) };
      break;
    }
    case 'record': {
      let record = acct.records[0];
      if (variant === 'proto') {
        // The CBOR encoder refuses a __proto__ key, so a hostile host sends
        // one in JSON next to a valid MAC for the real record.
        const uri = `${acct.space}/${acct.repo}/${collection}/${record.rkey}`;
        headers = createRecordMacHeaders(uri, record.cid, { ...mac, sharedSecret }).headers;
        const value = lexStringify(record.value).replace(/^\{/, '{"__proto__":{"cursor":"poisoned","uri":"poisoned"},"constructor":{"prototype":{"cursor":"poisoned"}},');
        body = `{"__proto__":{"cursor":"poisoned"},"uri":${JSON.stringify(uri)},"cid":"${record.cid}","value":${value}}`;
        expected = null;
        break;
      }
      const uri = `${acct.space}/${acct.repo}/${collection}/${record.rkey}`;
      const macRecord = variant === 'wrong-cid' ? acct.records[1] : record;
      headers = createRecordMacHeaders(uri, macRecord.cid, { ...mac, sharedSecret }).headers;
      body = lexStringify({ uri, cid: record.cid.toString(), value: record.value });
      expected = { uri, cid: record.cid.toString(), value: b64(encode(record.value)) };
      break;
    }
    case 'repo':
      if (variant === 'cbor-proto') {
        const hostile = [{ collection, rkey: 'hostile', bytes: hostileCbor, cid: await cidForCbor(hostileCbor) }];
        const hostileCommit = RepoCommit.fromRecords(hostile).toCommit({ repo: acct.repo, space: acct.space, rev });
        const chunks = [];
        for await (const chunk of writeRepoStar(hostileCommit, hostile)) chunks.push(chunk);
        headers = createCommitMacHeaders(hostileCommit, { ...mac, sharedSecret }).headers;
        body = Buffer.concat(chunks);
        expected = null;
        break;
      }
      if (variant === 'type-mismatch') {
        // A valid MAC over records the worker rejects while it streams them.
        const bad = await Promise.all([0, 1].map(async i => {
          const value = { $type: 'email.atmos.other', text: `${i}` };
          return { ...await serializeRecord(collection, `bad-${i}`, value), value };
        }));
        const badCommit = RepoCommit.fromRecords(bad).toCommit({ repo: acct.repo, space: acct.space, rev });
        const chunks = [];
        for await (const chunk of writeRepoStar(badCommit, bad)) chunks.push(chunk);
        headers = createCommitMacHeaders(badCommit, { ...mac, sharedSecret }).headers;
        body = Buffer.concat(chunks);
        expected = null;
        break;
      }
      headers = createCommitMacHeaders(macCommit, { ...mac, sharedSecret }).headers;
      body = acct.star;
      // The worker returns the STAR metadata, which carries its $type.
      expected = { commit: { ...wireCommit(commit), $type: 'atproto-space-repo' }, commitCID: await starCID(commit),
        records: acct.records.map(recordOut) };
      expected.indexCID = expected.commitCID;
      break;
    default:
      throw new Error('unknown kind');
  }
  if (variant === 'bad-mac') {
    const name = Object.keys(headers).find(key => key.toLowerCase() === 'signature');
    headers[name] = headers[name].replace(/:(.)/, (_, c) => `:${c === 'A' ? 'B' : 'A'}`);
  }
  return { headers: Object.entries(headers), body: b64(Buffer.from(body)), expected };
}

// Inputs for unpaired verification calls: the oracle encapsulates on the
// worker's behalf so the test can pass a fixed key share and secret.
async function unpaired({ account: id, kind, variant }) {
  const acct = accounts[id];
  const { keyShare, sharedSecret } = await encapsulate(acct.kem.did());
  const acceptSignature = formatMacRequest(kind === 'record' ? RECORD_MAC_PROFILE : COMMIT_MAC_PROFILE, keyShare);
  const reply = await respond({ account: id, kind, acceptSignature, variant });
  const input = { action: kind, repo: acct.repo, space: acct.space, keyShare, secret: b64(sharedSecret), headers: reply.headers };
  if (kind === 'record') input.uri = reply.expected?.uri ?? `${acct.space}/${acct.repo}/${collection}/${acct.records[0].rkey}`;
  return { input, body: reply.body, expected: reply.expected };
}

const lines = createInterface({ input: process.stdin });
for await (const line of lines) {
  const request = JSON.parse(line);
  let reply;
  try {
    switch (request.op) {
      case 'accounts': reply = { a: describe(accounts.a), b: describe(accounts.b) }; break;
      case 'respond': reply = await respond(request); break;
      case 'unpaired': reply = await unpaired(request); break;
      case 'legacyHostile': {
        // A correctly signed legacy CAR whose only block is hostile CBOR.
        const acct = accounts[request.account];
        const block = { collection, rkey: 'hostile', bytes: hostileCbor, cid: await legacyCidForCbor(hostileCbor) };
        const commit = await legacy.RepoCommit.fromRecords([block]).sign({ space: acct.space, author: acct.repo, rev }, acct.legacySigner);
        const car = [];
        for await (const chunk of legacy.serializeRepo(commit, [block])) car.push(chunk);
        reply = b64(Buffer.concat(car));
        break;
      }
      case 'legacyRepo': {
        const acct = accounts[request.account];
        const source = await legacy.verifyRepoCar([acct.legacyCar], { space: acct.space, author: acct.repo, didKey: acct.legacySigner.did(), expectValues: true });
        const records = [];
        for await (const record of source.records) {
          records.push({ collection: record.collection, rkey: record.rkey, cid: record.cid.toString(), value: b64(encode(record.record)) });
        }
        reply = {
          commit: { ver: source.commit.ver, repo: acct.repo, space: acct.space, rev: source.commit.rev, data: b64(source.commit.hash) },
          commitCID: (await cidForCbor(encode(source.commit))).toString(),
          indexCID: (await cidForCbor(encode(source.index))).toString(), records,
        };
        break;
      }
      default: throw new Error('unknown op');
    }
    process.stdout.write(`${JSON.stringify({ ok: reply })}\n`);
  } catch (err) {
    process.stdout.write(`${JSON.stringify({ error: String(err?.stack ?? err) })}\n`);
  }
}
