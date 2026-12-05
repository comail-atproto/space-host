import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { P256Keypair } from '@atproto/crypto';
import { RepoCommit, createCommitMacHeaders, createSpaceCredential, createRecordMacHeaders, decapsulate, parseMacRequest,
  writeRepoStar, serializeRecord, verifyCredentialSig, verifyCommit, verifyRecord } from '@atproto/space';
import { run } from './sdk.mjs';
import * as legacy from '@comail/space-legacy';
import { lexStringify } from '@atproto/lex-json';

const repo = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa';
const space = `at:space/${repo}/email.atmos.mailbox/primary`;
// The October 1 CAR recovery SDK predates at:space/ URIs.
const legacySpace = `at://${repo}/space/email.atmos.mailbox/primary`;
const rev = '3m3jn2yc3pk2a';
const b64 = bytes => Buffer.from(bytes).toString('base64');
async function fixture() {
  const kem = await P256Keypair.create();
  const request = await run({ action: 'encapsulate', kem: kem.did() });
  const macRequest = parseMacRequest(request.header, 'atproto-space-commit');
  const secret = decapsulate(kem, macRequest.keyShare);
  const record = await serializeRecord('email.atmos.message', 'synthetic', { $type: 'email.atmos.message', value: 'synthetic' });
  const commit = RepoCommit.fromRecords([record]).toCommit({ repo, space, rev });
  const chunks = [];
  for await (const chunk of writeRepoStar(commit, [record])) chunks.push(chunk);
  return { request, macRequest, secret, commit, bytes: Buffer.concat(chunks) };
}
test('stock credential signatures use the required scheme, label and tag', async () => {
  const key = await P256Keypair.create({ exportable: true });
  const headers = await run({ action: 'sign', key: b64(await key.export()), token: 'synthetic', audience: repo });
  assert.equal(headers.authorization, 'Atproto-Space-Credential synthetic');
  assert.match(headers['signature-input'], /^sig=.*;tag="atproto-space-credential"$/);
  await verifyCredentialSig(headers, key.did());
  await assert.rejects(verifyCredentialSig({ ...headers, authorization: "Atproto-Space-Credential tampered" }, key.did()));
});
test('prepares signed private reads with fresh response-MAC material', async () => {
  const key = await P256Keypair.create({ exportable: true });
  const kem = await P256Keypair.create();
  const input = { action: 'prepareRead', key: b64(await key.export()), token: 'synthetic', audience: repo, kem: kem.did() };
  await assert.rejects(run({ ...input, token: "synthetic\nother" }));
  const prepared = await run(input);
  assert.equal(prepared.headers.authorization, 'Atproto-Space-Credential synthetic');
  await verifyCredentialSig(prepared.headers, key.did());
  assert.equal(b64(decapsulate(kem, parseMacRequest(prepared.header, 'atproto-space-commit').keyShare)), prepared.secret);

  const next = await run({ ...input, record: true });
  await verifyCredentialSig(next.headers, key.did());
  assert.equal(b64(decapsulate(kem, parseMacRequest(next.header, 'atproto-space-record').keyShare)), next.secret);
  assert.equal(parseMacRequest(prepared.header, 'atproto-space-commit').keyShare, prepared.keyShare);
  assert.equal(parseMacRequest(next.header, 'atproto-space-record').keyShare, next.keyShare);
  assert.notEqual(next.keyShare, prepared.keyShare);
  assert.notEqual(next.header, prepared.header);
  assert.notEqual(next.secret, prepared.secret);
});

test('paired reads verify the sealed commit target and reject changed phase data', async () => {
  const makeRead = async () => {
    const key = await P256Keypair.create({ exportable: true });
    const kem = await P256Keypair.create();
    const session = {};
    const prepared = await run({
      action: 'prepareRead', readAction: 'commit', key: b64(await key.export()), token: 'synthetic',
      audience: repo, kem: kem.did(), repo, space,
    }, [], session);
    assert.equal(prepared.phase, 'prepared');
    assert.deepEqual(Object.keys(prepared).sort(), ['acceptSignature', 'headers', 'phase']);
    assert.equal(prepared.headers.authorization, 'Atproto-Space-Credential synthetic');
    const record = await serializeRecord('email.atmos.message', 'synthetic', { $type: 'email.atmos.message', value: 'synthetic' });
    const commit = RepoCommit.fromRecords([record]).toCommit({ repo, space, rev });
    const macRequest = parseMacRequest(prepared.acceptSignature, 'atproto-space-commit');
    const sharedSecret = decapsulate(kem, macRequest.keyShare);
    const headers = createCommitMacHeaders(commit, { ...macRequest, sharedSecret }).headers;
    const body = Buffer.from(lexStringify({ commit }));
    return { session, prepared, commit, macRequest, sharedSecret, headers, body };
  };

  const valid = await makeRead();
  const verified = await run({ action: 'verifyRead', phase: 'response', headers: Object.entries(valid.headers) }, [valid.body], valid.session);
  assert.equal(verified.rev, rev);
  await assert.rejects(run({ action: 'verifyRead', phase: 'response', headers: Object.entries(valid.headers) }, [valid.body], valid.session), /phase|reuse|prepared/i);

  const wrongPhase = await makeRead();
  await assert.rejects(run({ action: 'verifyRead', phase: 'prepared', headers: Object.entries(wrongPhase.headers) }, [wrongPhase.body], wrongPhase.session));

  const retargeted = await makeRead();
  await assert.rejects(run({ action: 'verifyRead', phase: 'response', repo: 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb', headers: Object.entries(retargeted.headers) }, [retargeted.body], retargeted.session));

  const badHeader = await makeRead();
  const changedHeaders = { ...badHeader.headers, 'atproto-space-commit': `${badHeader.headers['atproto-space-commit']}x` };
  await assert.rejects(run({ action: 'verifyRead', phase: 'response', headers: Object.entries(changedHeaders) }, [badHeader.body], badHeader.session));

  const badBody = await makeRead();
  const changedCommit = { ...badBody.commit, rev: `${rev}x` };
  await assert.rejects(run({ action: 'verifyRead', phase: 'response', headers: Object.entries(badBody.headers) }, [Buffer.from(lexStringify({ commit: changedCommit }))], badBody.session));
});

test('paired record reads bind the URI before receiving the response', async () => {
  const key = await P256Keypair.create({ exportable: true });
  const kem = await P256Keypair.create();
  const uri = `${space}/${repo}/email.atmos.message/synthetic`;
  const session = {};
  const prepared = await run({
    action: 'prepareRead', readAction: 'record', key: b64(await key.export()), token: 'synthetic',
    audience: repo, kem: kem.did(), repo, space, uri,
  }, [], session);
  const macRequest = parseMacRequest(prepared.acceptSignature, 'atproto-space-record');
  const sharedSecret = decapsulate(kem, macRequest.keyShare);
  const value = { $type: 'email.atmos.message', value: 'synthetic' };
  const { cid, bytes } = await serializeRecord('email.atmos.message', 'synthetic', value);
  const record = { uri, cid: cid.toString(), value };
  const headers = createRecordMacHeaders(uri, cid, { ...macRequest, sharedSecret }).headers;
  const verified = await run({ action: 'verifyRead', phase: 'response', headers: Object.entries(headers) }, [Buffer.from(lexStringify(record))], session);
  assert.deepEqual(verified, { ...record, value: b64(bytes) });

  const wrongURI = `${uri}-other`;
  const other = { ...record, uri: wrongURI };
  const otherHeaders = createRecordMacHeaders(wrongURI, cid, { ...macRequest, sharedSecret }).headers;
  const freshSession = {};
  await run({
    action: 'prepareRead', readAction: 'record', key: b64(await key.export()), token: 'synthetic',
    audience: repo, kem: kem.did(), repo, space, uri,
  }, [], freshSession);
  await assert.rejects(run({ action: 'verifyRead', phase: 'response', headers: Object.entries(otherHeaders) }, [Buffer.from(lexStringify(other))], freshSession));
});

function launchWorker(t) {
  const child = spawn(process.execPath, [fileURLToPath(new URL('./worker.mjs', import.meta.url))], {
    stdio: ['ignore', 'pipe', 'ignore', 'pipe'],
  });
  t.after(() => child.kill());
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  const worker = {};
  const send = (message, start = false) => {
    if (start) worker.nonce = Array.from(randomBytes(26), b => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[b % 32]).join('');
    child.stdio[3].write(`${start ? `>${worker.nonce}` : ''}${JSON.stringify(message)}\n`);
  };
  const receive = async () => {
    const line = await lines.next();
    assert.equal(line.done, false);
    return JSON.parse(line.value);
  };
  return Object.assign(worker, { child, send, receive, lines, exited: once(child, 'exit') });
}

function sendBody(worker, body) {
  const size = Buffer.alloc(4);
  size.writeUInt32BE(body.length);
  worker.child.stdio[3].write(Buffer.concat([size, body, Buffer.alloc(4)]));
}

test('worker accepts one bound response phase and rejects retargeting', async t => {
  const key = await P256Keypair.create({ exportable: true });
  const kem = await P256Keypair.create();
  const input = { action: 'prepareRead', readAction: 'commit', key: b64(await key.export()), token: 'synthetic',
    audience: repo, kem: kem.did(), repo, space };
  const record = await serializeRecord('email.atmos.message', 'synthetic', { $type: 'email.atmos.message', value: 'synthetic' });
  const commit = RepoCommit.fromRecords([record]).toCommit({ repo, space, rev });

  const worker = launchWorker(t);
  let lastHeaders;
  let lastAcceptSignature;
  for (let i = 0; i < 3; i++) {
    worker.send({ phase: 'prepare', input }, true);
    const prepared = await worker.receive();
    assert.deepEqual(Object.keys(prepared).sort(), ['acceptSignature', 'headers', 'phase']);
    assert.notEqual(prepared.acceptSignature, lastAcceptSignature);
    const request = parseMacRequest(prepared.acceptSignature, 'atproto-space-commit');
    const headers = createCommitMacHeaders(commit, { ...request, sharedSecret: decapsulate(kem, request.keyShare) }).headers;
    worker.send({ phase: 'response', headers: Object.entries(i === 2 ? lastHeaders : headers) });
    sendBody(worker, Buffer.from(lexStringify({ commit })));
    if (i < 2) {
      assert.equal((await worker.receive()).result.rev, rev);
      assert.deepEqual(await worker.receive(), { phase: 'done', nonce: worker.nonce });
    }
    lastHeaders = headers;
    lastAcceptSignature = prepared.acceptSignature;
  }
  assert.equal((await worker.exited)[0], 1);
  assert.equal((await worker.lines.next()).done, true);

  for (const message of [
    { phase: 'prepared', headers: [] },
    { phase: 'response', headers: [], repo: 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb' },
  ]) {
    const invalid = launchWorker(t);
    invalid.send({ phase: 'prepare', input }, true);
    await invalid.receive();
    invalid.send(message);
    assert.equal((await invalid.exited)[0], 1);
    assert.equal((await invalid.lines.next()).done, true);
  }
});

test('worker does not pass a credential clock override to the next call', async t => {
  const worker = launchWorker(t);
  const key = await P256Keypair.create();
  const keyID = key.did();
  const credential = { iss: repo, sub: space, keypair: key, keyId: keyID };
  const now = Date.now;
  const past = now() - 24 * 60 * 60 * 1000;
  let oldToken;
  try {
    Date.now = () => past;
    oldToken = await createSpaceCredential(credential);
  } finally {
    Date.now = now;
  }
  const currentToken = await createSpaceCredential(credential);
  const input = { action: 'credential', issuer: repo, space, keyID, signingKey: key.did() };
  for (const params of [{ ...input, token: oldToken, now: past }, { ...input, token: currentToken }]) {
    worker.send({ phase: 'call', input: params }, true);
    worker.child.stdio[3].write(Buffer.alloc(4));
    assert.equal((await worker.receive()).result.sub, space);
    assert.deepEqual(await worker.receive(), { phase: 'done', nonce: worker.nonce });
  }
  worker.child.stdio[3].end();
  assert.equal((await worker.exited)[0], 0);
});

test('each stock KEM request has a new secret and key share', async () => {
  const { request } = await fixture();
  const kem = await P256Keypair.create();
  const next = await run({ action: 'encapsulate', kem: kem.did() });
  assert.notEqual(next.header, request.header);
  assert.notEqual(next.secret, request.secret);
});
test('stock STAR verifier rejects wrong targets, missing MACs, tampering and truncation', async () => {
  const { request, macRequest, secret, commit, bytes } = await fixture();
  const input = { action: 'repo', repo, space, secret: request.secret,
    keyShare: request.keyShare, headers: Object.entries(createCommitMacHeaders(commit, { ...macRequest, sharedSecret: secret }).headers) };
  const verified = await run(input, [bytes]);
  assert.equal(verified.records.length, 1);
  assert.equal(verified.commit.rev, rev);
  assert.equal(bytes.at(-1), 0, 'STAR archives require an end control byte');
  await assert.rejects(run(input, [Buffer.concat([bytes, Buffer.from([1])])]));
  const badControl = Buffer.from(bytes); badControl[badControl.length - 1] = 2;
  await assert.rejects(run(input, [badControl]));
  for (const change of [{ repo: 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb' }, { space: `${space}-wrong` }, { headers: [] }, { secret: b64(new Uint8Array(32)) }]) {
    await assert.rejects(run({ ...input, ...change }, [bytes]));
  }
  await assert.rejects(run(input, [bytes.subarray(0, bytes.length - 1)]));
  const corrupt = Buffer.from(bytes); corrupt[corrupt.length - 1] ^= 1;
  await assert.rejects(run(input, [corrupt]));
});

test('stock STAR verifies an empty repository and requires its end byte', async () => {
  const { request, macRequest, secret } = await fixture();
  const commit = RepoCommit.fromRecords([]).toCommit({ repo, space, rev });
  const chunks = [];
  for await (const chunk of writeRepoStar(commit, [])) chunks.push(chunk);
  const archive = Buffer.concat(chunks);
  const input = { action: 'repo', repo, space, secret: request.secret,
    keyShare: request.keyShare, headers: Object.entries(createCommitMacHeaders(commit, { ...macRequest, sharedSecret: secret }).headers) };
  assert.equal(archive.at(-1), 0);
  assert.deepEqual((await run(input, [archive])).records, []);
  await assert.rejects(run(input, [archive.subarray(0, archive.length - 1)]));
});

test('stock SDK preserves authenticated October 1 CAR recovery', async () => {
  const key = await P256Keypair.create();
  const record = await legacy.serializeRecord('email.atmos.message', 'synthetic', { $type: 'email.atmos.message', value: 'synthetic' });
  const commit = await legacy.RepoCommit.fromRecords([record]).sign({ space: legacySpace, author: repo, rev }, key);
  const input = { space: legacySpace, repo, signingKey: key.did() };
  assert.equal(await run({ ...input, action: 'legacyCommit', commit: lexStringify(commit) }), true);
  const chunks = [];
  for await (const chunk of legacy.serializeRepo(commit, [record])) chunks.push(chunk);
  const bytes = Buffer.concat(chunks);
  const restored = await run({ ...input, action: 'legacyRepo' }, [bytes]);
  assert.equal(restored.commit.rev, rev);
  assert.equal(restored.records.length, 1);
  await assert.rejects(run({ ...input, action: 'legacyRepo', space: `${legacySpace}-wrong` }, [bytes]));
  await assert.rejects(run({ ...input, action: 'legacyRepo' }, [bytes.subarray(0, bytes.length - 1)]));
});

test('commit and record checks accept valid proofs and reject wrong targets and MACs', async () => {
  const { request, macRequest, secret, commit } = await fixture();
  const commitInput = { action: 'commit', repo, space, secret: request.secret,
    keyShare: request.keyShare, headers: Object.entries(createCommitMacHeaders(commit, { ...macRequest, sharedSecret: secret }).headers) };
  const commitParams = { repo, space, keyShare: request.keyShare, sharedSecret: secret, headers: new Headers(createCommitMacHeaders(commit, { ...macRequest, sharedSecret: secret }).headers) };
  assert.equal(verifyCommit(commit, commitParams), undefined);
  assert.throws(() => verifyCommit(commit, { ...commitParams, space: `${space}-wrong` }));
  const commitBody = Buffer.from(lexStringify({ commit }));
  assert.equal((await run(commitInput, [commitBody])).rev, rev);
  await assert.rejects(run({ ...commitInput, space: `${space}-wrong` }, [commitBody]));
  await assert.rejects(run({ ...commitInput, secret: b64(new Uint8Array(32)) }, [commitBody]));
  const uri = `${space}/${repo}/email.atmos.message/synthetic`;
  const value = { $type: 'email.atmos.message', value: 'synthetic' };
  const { cid, bytes } = await serializeRecord('email.atmos.message', 'synthetic', value);
  const record = { uri, cid: cid.toString(), value };
  const kem = await P256Keypair.create();
  const recordRequest = await run({ action: 'encapsulate', kem: kem.did(), record: true });
  const parsed = parseMacRequest(recordRequest.header, 'atproto-space-record');
  const recordSecret = decapsulate(kem, parsed.keyShare);
  const recordHeaders = createRecordMacHeaders(uri, cid, { ...parsed, sharedSecret: recordSecret }).headers;
  const recordParams = { uri, keyShare: recordRequest.keyShare, sharedSecret: recordSecret, headers: new Headers(recordHeaders) };
  assert.equal(await verifyRecord(record, recordParams), undefined);
  await assert.rejects(verifyRecord(record, { ...recordParams, uri: `${uri}-wrong` }));
  const recordInput = { action: 'record', uri, secret: recordRequest.secret, keyShare: recordRequest.keyShare, headers: Object.entries(recordHeaders) };
  assert.deepEqual(await run(recordInput, [Buffer.from(lexStringify(record))]), { ...record, value: b64(bytes) });
  await assert.rejects(run({ ...recordInput, uri: `${uri}-wrong` }, [Buffer.from(lexStringify(record))]));
  await assert.rejects(run({ ...recordInput, secret: b64(new Uint8Array(32)) }, [Buffer.from(lexStringify(record))]));
  await assert.rejects(run(recordInput, [Buffer.from(lexStringify({ ...record, value: { ...value, value: 'tampered' } }))]));
});

// Vectors recorded with the curves' default 8-bit base-point table. ECDSA
// here is deterministic (RFC 6979), so a smaller table must give the same bytes.
test('signatures and shared secrets match the default table', async () => {
  const { Secp256k1Keypair, verifySignature } = await import('@atproto/crypto');
  const { p256 } = await import('@noble/curves/p256');
  const message = new TextEncoder().encode('comail fixed test vector');
  const hex = value => Buffer.from(value).toString('hex');
  const p = await P256Keypair.import(Buffer.from('c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721', 'hex'));
  const k = await Secp256k1Keypair.import(Buffer.from('ebb2c082fd7727890a28ac82f6bdf97bad8de9f5d7c9028692de1a255cad3e0f', 'hex'));
  const p256Sig = '85cee67e22fe5639df10e4759be5f0c4dab92211edf17e8999406c3450052fd71f7e69a183e0d22f4ee5d375c519253fd998bbc5600962ace8b0c4f9979bff87';
  const k256Sig = '678d8fa6c21c3f26336f699e68d7ef824652037e8fde894cfa520f159430c49c6e95ea20c07251f83118fcef7258485d51c18654f51365262c18badff6e3a4f9';
  assert.equal(p.did(), 'did:key:zDnaepBuvsQ8cpsWrVKw8fbpGpvPeNSjVPTWoq6cRqaYzBKVP');
  assert.equal(k.did(), 'did:key:zQ3shnh3Df2QjHkBSE5wNJbCvXftPtSd2bwiL6Ak7zc1KQJo6');
  assert.equal(hex(await p.sign(message)), p256Sig);
  assert.equal(hex(await k.sign(message)), k256Sig);
  assert.ok(await verifySignature(p.did(), message, Buffer.from(p256Sig, 'hex')));
  assert.ok(await verifySignature(k.did(), message, Buffer.from(k256Sig, 'hex')));
  const peer = p256.getPublicKey(Buffer.from('0c14a4dcbd6f2b6cc0d7fbda56d9a0e3c1a6e3d8a4c1f7b2e9d0c3b4a5f60718', 'hex'));
  assert.equal(hex(p256.getSharedSecret(Buffer.from('c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721', 'hex'), peer)),
    '03328e47b821c8c2f8d44be92fff34c136d3d93b0e7124bb81f07e014fd5654cf7');
});

// Building the default 8-bit P-256 table on first use takes thousands of
// point additions in every fresh isolate. Loading the SDK builds a 4-bit
// table instead, so a read's first signature and key share need far fewer.
test('a fresh SDK load does not build the 8-bit P-256 table on first use', { skip: process.env.COMAIL_SPACES_ISOLATE_TUNING === 'off' }, async () => {
  const script = `
    const { p256 } = await import('@noble/curves/p256');
    const { run } = await import(${JSON.stringify(new URL('./sdk.mjs', import.meta.url).href)});
    const kem = ${JSON.stringify((await P256Keypair.create()).did())};
    let additions = 0;
    const add = p256.Point.prototype.add;
    p256.Point.prototype.add = function (other) { additions++; return add.call(this, other); };
    await run({ action: 'sign', key: Buffer.from('c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721', 'hex').toString('base64'), token: 't', audience: ${JSON.stringify(repo)} });
    await run({ action: 'encapsulate', kem });
    console.log(additions);`;
  const child = spawn(process.execPath, ['--input-type=module', '-e', script], { cwd: fileURLToPath(new URL('.', import.meta.url)) });
  let output = '';
  child.stdout.on('data', chunk => { output += chunk; });
  const [code] = await once(child, 'exit');
  assert.equal(code, 0);
  assert.ok(Number(output) < 1000, `first sign and key share used ${Number(output)} point additions`);
});

// The legacy CAR verifier is most of the bundle, and only legacy calls use it.
test('loading the SDK does not load the legacy verifier until a legacy call', async () => {
  const script = `
    const { registerHooks } = await import('node:module');
    const loaded = [];
    registerHooks({ load(url, context, next) { loaded.push(url); return next(url, context); } });
    const { run } = await import(${JSON.stringify(new URL('./sdk.mjs', import.meta.url).href)});
    const before = loaded.some(url => url.includes('/legacy/'));
    await run({ action: 'legacyCommit', commit: '{}', space: 'x', repo: 'x', signingKey: 'x' }).catch(() => {});
    console.log(JSON.stringify({ before, after: loaded.some(url => url.includes('/legacy/')) }));`;
  const child = spawn(process.execPath, ['--input-type=module', '-e', script], { cwd: fileURLToPath(new URL('.', import.meta.url)) });
  let output = '';
  child.stdout.on('data', chunk => { output += chunk; });
  const [code] = await once(child, 'exit');
  assert.equal(code, 0);
  assert.deepEqual(JSON.parse(output), { before: false, after: true });
});
