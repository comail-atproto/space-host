// Test oracle for the SDK worker tests. It plays the space host for two
// synthetic accounts: it builds fixed records, answers MAC requests, and
// reports the output the worker must return. One JSON request per stdin line,
// one JSON reply per stdout line.
import { createHash, createHmac } from 'node:crypto';
import { createInterface } from 'node:readline';
import { P256Keypair, Secp256k1Keypair } from '@atproto/crypto';
import { encode } from '@atproto/lex-cbor';
import { writeStar } from '@atproto/star';
import { cidForCbor } from '@atproto/lex-data';
import { lexStringify } from '@atproto/lex-json';
import { parseDictionary, serializeDictionary, serializeInnerList } from '../node_modules/@atproto/space/node_modules/structured-headers/dist/index.js';
import { COMMIT_MAC_PROFILE, RECORD_MAC_PROFILE, RepoCommit, createCommitMacHeaders,
  createRecordMacHeaders, createSpaceCredential, decapsulate, encapsulate, formatMacRequest,
  parseMacRequest, serializeRecord, verifyCredentialSig, writeRepoStar } from '@atproto/space';
import * as legacy from '@comail/space-legacy';
import { run } from '../sdk.mjs';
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
  if (variant === 'wrong-version') commit = { ...commit, ver: 2 };
  if (variant === 'bad-rev') commit = { ...commit, rev: 'not-a-tid' };
  if (variant === 'changed-data') commit = { ...commit, data: new Uint8Array(3) };
  if (variant === 'commit-extension') commit = { ...commit, extension: 'synthetic' };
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
      if (variant === 'lex') {
        const value = { $type: collection, text: 'Unicode \u2603', empty: new Uint8Array(), bytes: new Uint8Array([0, 1, 2, 255]), link: record.cid, list: [null, true, false, -1, 9007199254740991], constructor: 'plain value', '\u2603': 1 };
        record = { ...await serializeRecord(collection, record.rkey, value), value };
      }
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
      if (variant.startsWith('star-')) {
        let meta = { $type: 'atproto-space-repo', ...commit };
        let pairs = acct.records.map(r => ({ key: Buffer.from(`${r.collection}/${r.rkey}`), value: r.bytes }));
        switch (variant) {
          case 'star-type': meta.$type = 'atproto-space-meta'; break;
          case 'star-rev': meta.rev = 'not-a-tid'; break;
          case 'star-version': meta.ver = 2; break;
          case 'star-omit': pairs.pop(); break;
          case 'star-add': pairs.push({ key: Buffer.from(`${collection}/zz-extra`), value: encode({ $type: collection, text: 'extra' }) }); break;
          case 'star-change': pairs[0].value = encode({ $type: collection, text: 'changed' }); break;
          case 'star-order': [pairs[0], pairs[1]] = [pairs[1], pairs[0]]; break;
          case 'star-repeat': pairs.unshift(pairs[0]); break;
          case 'star-path': pairs[0].key = Buffer.from('not-a-path'); break;
          case 'star-cbor': pairs[0].value = Uint8Array.of(0xa1); break;
          case 'star-nonmap': pairs[0].value = encode('hello'); break;
          case 'star-meta-limit': meta.filler = 'x'.repeat(64 * 1024); break;
          case 'star-key-limit': pairs[0].key = Buffer.from(`${collection}/${'x'.repeat(4 * 1024)}`); break;
          case 'star-value-limit': pairs[0].value = new Uint8Array(1024 * 1024 + 1); break;
          case 'star-empty': meta = { $type: 'atproto-space-repo', ...new RepoCommit().toCommit({ repo: acct.repo, space: acct.space, rev }) }; pairs = []; break;
          default: throw new Error('unknown STAR fixture');
        }
        const chunks = [];
        for await (const chunk of writeStar(meta, pairs)) chunks.push(chunk);
        body = Buffer.concat(chunks);
        if (variant === 'star-value-limit') body = body.subarray(0, body.length - pairs[0].value.length - 1);
        headers = createCommitMacHeaders(meta, { ...mac, sharedSecret }).headers;
        expected = null;
        break;
      }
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

// Build authenticated candidates without weakening the reference verifier.
async function starCandidate(request) {
  const acct = accounts.a;
  const pairs = request.pairs?.map(({ key, value }) => ({ key: Buffer.from(key, 'base64'), value: Buffer.from(value, 'base64') })) ??
    acct.records.map(r => ({ key: Buffer.from(`${r.collection}/${r.rkey}`), value: r.bytes }));
  const records = await Promise.all(pairs.map(async ({ key, value }) => {
    const [collection, rkey] = key.toString().split('/');
    return { collection, rkey, cid: await cidForCbor(value) };
  }));
  const meta = { $type: 'atproto-space-repo', ...RepoCommit.fromRecords(records).toCommit({ repo: acct.repo, space: acct.space, rev }), ...request.meta };
  if (request.data !== undefined) meta.data = Buffer.from(request.data, 'base64');
  if (request.omit) delete meta[request.omit];
  const { keyShare, sharedSecret } = await encapsulate(acct.kem.did());
  const mac = parseMacRequest(formatMacRequest(COMMIT_MAC_PROFILE, keyShare), COMMIT_MAC_PROFILE);
  const headers = createCommitMacHeaders(meta, { ...mac, sharedSecret }).headers;
  const chunks = [];
  for await (const chunk of writeStar(meta, pairs)) chunks.push(chunk);
  return { input: { action: 'repo', repo: acct.repo, space: acct.space, keyShare, secret: b64(sharedSecret), headers: Object.entries(headers) }, body: b64(Buffer.concat(chunks)) };
}

async function credentialCandidate(request) {
  const acct = accounts.a;
  const signer = request.algorithm === 'ES256K' ? await Secp256k1Keypair.import(seed('synthetic-k256')) : acct.issuer;
  const header = { alg: signer.jwtAlg, typ: 'atproto-space-credential+jwt', kid: '#atproto', ...request.header };
  const payload = { iss: acct.repo, sub: acct.space, iat: now / 1000, exp: now / 1000 + 600, jti: 'synthetic', cnf: { kid: acct.signing.did() }, ...request.payload };
  if (request.cnfExtension) payload.cnf.extra = true;
  if (request.omitHeader) delete header[request.omitHeader];
  if (request.omit) delete payload[request.omit];
  const part = x => Buffer.from(JSON.stringify(x)).toString('base64url');
  const signed = `${part(header)}.${part(payload)}`;
  const signature = Buffer.from(await signer.sign(Buffer.from(signed)));
  if (request.badSignature) signature[0] ^= 1;
  if (request.highS) {
    const order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
    const high = order - BigInt('0x' + signature.subarray(32).toString('hex'));
    signature.set(Buffer.from(high.toString(16).padStart(64, '0'), 'hex'), 32);
  }
  return { action: 'credential', token: `${signed}.${signature.toString('base64url')}`, issuer: acct.repo, space: acct.space, keyID: acct.signing.did(), signingKey: signer.did(), freshKey: signer.did(), now: now + 1000, ...request.input };
}

const lines = createInterface({ input: process.stdin });
for await (const line of lines) {
  const request = JSON.parse(line);
  let reply;
  try {
    switch (request.op) {
      case 'star': reply = await starCandidate(request); break;
      case 'credential': reply = await credentialCandidate(request); break;
      case 'remac': {
        const input = request.input;
        const headers = new Headers(input.headers);
        const profile = input.action === 'record' ? RECORD_MAC_PROFILE : COMMIT_MAC_PROFILE;
        const params = serializeInnerList(parseDictionary(headers.get('signature-input')).get('mac'));
        const covered = serializeDictionary(parseDictionary(headers.get(profile)));
        const base = `"${profile}";sf: ${covered}\n"@signature-params": ${params}`;
        headers.set('signature', 'mac=:' + createHmac('sha256', Buffer.from(input.secret, 'base64')).update(base).digest('base64') + ':');
        reply = [...headers.entries()]; break;
      }
      case 'verify': {
        const savedNow = Date.now;
        try {
          if (request.input.now !== undefined) Date.now = () => request.input.now;
          reply = { accepted: true, result: await run(request.input, [Buffer.from(request.body ?? '', 'base64')]) };
        }
        catch { reply = { accepted: false }; }
        finally { Date.now = savedNow; }
        break;
      }
      case 'verifyRequest': {
        await verifyCredentialSig(request.headers, accounts[request.account].signing.did());
        reply = true; break;
      }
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
