import test from 'node:test';
import assert from 'node:assert/strict';
import { P256Keypair } from '@atproto/crypto';
import {
  RepoCommit,
  decapsulate,
  parseMacRequest,
  createCommitMacHeaders,
  createRecordMacHeaders,
  serializeRecord,
  writeRepoStar,
  verifyCredentialSig,
} from '@atproto/space';
import { lexStringify } from '@atproto/lex-json';
import { run } from './sdk.mjs';
const repo = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa';
const space = `at:space/${repo}/email.atmos.mailbox/primary`;
const uri = `${space}/${repo}/email.atmos.message/synthetic`;
const value = { $type: 'email.atmos.message', value: 'synthetic' };
const b64 = (x) => Buffer.from(x).toString('base64');
const pairs = (headers) => Object.entries(headers);
const body = (x) => Buffer.from(lexStringify(x));
async function make(record = false) {
  const key = await P256Keypair.create();
  const request = await run({ action: 'encapsulate', kem: key.did(), record });
  const parsed = parseMacRequest(
    request.header,
    record ? 'atproto-space-record' : 'atproto-space-commit',
  );
  const secret = decapsulate(key, parsed.keyShare);
  assert.equal(b64(secret), request.secret);
  return { request, parsed, secret };
}
test('stock signature accepts original and rejects tampered authorization', async () => {
  const key = await P256Keypair.create({ exportable: true });
  const headers = await run({
    action: 'sign',
    key: b64(await key.export()),
    token: 'synthetic',
    audience: repo,
  });
  await verifyCredentialSig(headers, key.did());
  await assert.rejects(
    verifyCredentialSig(
      { ...headers, authorization: 'Atproto-Space-Credential tampered' },
      key.did(),
    ),
  );
});
test('HPKE commit and STAR proofs bind target, headers, key, and bytes', async () => {
  const { request, parsed, secret } = await make();
  const rec = await serializeRecord('email.atmos.message', 'synthetic', value);
  const commit = RepoCommit.fromRecords([rec]).toCommit({ repo, space, rev: '3m3jn2yc3pk2a' });
  const headers = createCommitMacHeaders(commit, { ...parsed, sharedSecret: secret }).headers;
  const common = {
    repo,
    space,
    keyShare: request.keyShare,
    secret: request.secret,
    headers: pairs(headers),
  };
  const input = { ...common, action: 'commit' };
  assert.equal((await run(input, [body({ commit })])).repo, repo);
  for (const change of [
    { space: space + 'x' },
    { repo: 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb' },
    { keyShare: repo },
    { secret: b64(new Uint8Array(32)) },
    { headers: pairs({ ...headers, signature: '' }) },
    {
      headers: pairs({ ...headers, 'atproto-space-commit': headers['atproto-space-commit'] + 'x' }),
    },
  ])
    await assert.rejects(run({ ...input, ...change }, [body({ commit })]));
  const chunks = [];
  for await (const x of writeRepoStar(commit, [rec])) chunks.push(x);
  const archive = Buffer.concat(chunks);
  assert.equal((await run({ ...common, action: 'repo' }, [archive])).records.length, 1);
  await assert.rejects(run({ ...common, action: 'repo' }, [archive.subarray(0, -1)]));
  await assert.rejects(
    run({ ...common, action: 'repo', headers: pairs({ ...headers, signature: '' }) }, [archive]),
  );
});
test('HPKE record proof binds URI, value, signature, and key', async () => {
  const { request, parsed, secret } = await make(true);
  const { cid, bytes } = await serializeRecord('email.atmos.message', 'synthetic', value);
  const record = { uri, cid: cid.toString(), value };
  const headers = createRecordMacHeaders(uri, cid, { ...parsed, sharedSecret: secret }).headers;
  const input = {
    action: 'record',
    uri,
    keyShare: request.keyShare,
    secret: request.secret,
    headers: pairs(headers),
  };
  assert.deepEqual(await run(input, [body(record)]), { ...record, value: b64(bytes) });
  for (const change of [
    { uri: uri + 'x' },
    { keyShare: repo },
    { secret: b64(new Uint8Array(32)) },
    { headers: pairs({ ...headers, signature: '' }) },
    {
      headers: pairs({ ...headers, 'atproto-space-record': headers['atproto-space-record'] + 'x' }),
    },
  ])
    await assert.rejects(run({ ...input, ...change }, [body(record)]));
  await assert.rejects(run(input, [body({ ...record, value: { ...value, value: 'tampered' } })]));
});
