import { isDeepStrictEqual } from 'node:util';
import { json } from 'node:stream/consumers';
import { cidForRawBytes, isTypedBlobRef } from '@atproto/lex-data';
import { readRepoStar, readSpaceMetaStar } from '@atproto/space';

const mailbox = 'email.atmos.mailbox';
const star = 'application/vnd.dasl.star';
const privatePolicy = { $type: 'com.atproto.memberspace.policy', publicRead: false, publicWrite: false,
  publishPolicy: false, publishMembers: false };

// Provider errors, archive contents and session data must stay out of CLI output.
class TransferError extends Error {}
function check(ok, reason) {
  if (!ok) throw new TransferError(reason);
}

function client({ origin, accessJwt }, request) {
  const url = new URL(origin);
  check(url.protocol === 'https:' && url.origin === origin && typeof accessJwt === 'string' && accessJwt.length,
    'Expected an HTTPS origin and an access token.');
  return async (method, params, body, type) => {
    const endpoint = new URL('/xrpc/com.atproto.' + method, origin);
    endpoint.search = new URLSearchParams(params);
    const headers = { authorization: 'Bearer ' + accessJwt };
    if (body) headers['content-type'] = type;
    const res = await request(endpoint, { method: body ? 'POST' : 'GET', headers, body,
      redirect: 'error', signal: AbortSignal.timeout(60000) });
    check(res.ok, `${method} failed (HTTP ${res.status}).`);
    return res;
  };
}

async function bytes(response, limit) {
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    check(size <= limit, 'Transfer size limit exceeded.');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function inspect(meta, archive, space, did) {
  const { policy, policyState, writers, space: name } = await readSpaceMetaStar([meta]);
  check(name === space && isDeepStrictEqual(policy, privatePolicy) && !policyState.length &&
    writers.length === 1 && writers[0].did === did, 'Expected a private, single-owner mailbox.');
  const repo = await readRepoStar([archive]);
  try {
    return await inspectRecords(repo, space, did, writers[0]);
  } finally {
    await repo[Symbol.asyncDispose]();
  }
}

async function inspectRecords(repo, space, did, writer) {
  const { commit } = repo;
  check(commit.space === space && commit.repo === did && commit.rev === writer.repoRev &&
    Buffer.from(commit.data).equals(writer.data), 'Mailbox metadata and records disagree.');
  const blobs = new Map();
  let messages = 0;
  // The SDK checks the record set against the commit only after the last record.
  for await (const { collection, record } of repo.records) {
    if (collection !== 'email.atmos.message') continue;
    const { raw } = record;
    check(isTypedBlobRef(raw) && raw.mimeType === 'message/rfc822' && raw.size > 0 &&
      raw.size <= 10 * 1024 * 1024, 'Invalid message blob.');
    blobs.set(raw.ref.toString(), raw.size);
    messages++;
  }
  return { commit, blobs, messages };
}

export async function transferMailbox({ did, source, destination }, copy = false, request = fetch) {
  check(/^did:plc:[a-z2-7]{24}$/.test(did) && source.origin !== destination.origin,
    'Expected one PLC DID and two different PDSs.');
  check(source.accessJwt !== destination.accessJwt, 'Each PDS needs its own account session.');
  const from = client(source, request);
  const to = client(destination, request);
  const space = `at:space/${did}/${mailbox}/primary`;
  const target = { space, repo: did };

  async function list() {
    const result = await (await to('space.listSpaces', { spaceDid: did, spaceType: mailbox })).json();
    check(Array.isArray(result.spaces) && !result.cursor, 'Could not check the destination.');
    return result.spaces;
  }
  async function checkAccounts() {
    const old = await (await from('server.getSession')).json();
    const next = await (await to('server.getSession')).json();
    check(old.did === did && old.active === true && next.did === did && next.active === false &&
      next.status === 'deactivated', 'Expected the same account, active only on the source.');
    check((await list()).length === 0, 'Destination already has a mailbox.');
  }
  await checkAccounts();
  const meta = await bytes(await from('space.exportSpaceMeta', { space }), 1024 * 1024);
  const archive = await bytes(await from('space.getRepo', target), 100 * 1024 * 1024);
  const { commit, blobs, messages } = await inspect(meta, archive, space, did);
  const hash = Buffer.from(commit.data).toString('base64').replace(/=+$/, '');
  async function checkSource() {
    const { commit: latest } = await (await from('space.getLatestCommit', target)).json();
    check(latest.repo === did && latest.space === space && latest.rev === commit.rev &&
      latest.data?.$bytes === hash, 'Source mailbox changed.');
  }
  async function readMessage(pds, cid, size) {
    const raw = await bytes(await pds('space.getBlob', { ...target, cid }), size);
    check(raw.length === size && (await cidForRawBytes(raw)).toString() === cid, 'Message bytes changed.');
    return raw;
  }
  await checkSource();
  for (const [cid, size] of blobs) await readMessage(from, cid, size);
  await checkSource();
  if (copy) {
    // importRepo replaces the entire repo. Only a new, exclusively held account is safe.
    await checkAccounts();
    await to('space.importSpaceMeta', {}, meta, star);
    await to('space.importRepo', {}, archive, star);
    const [saved] = await list();
    check(saved?.space === space && saved.data?.$bytes === hash, 'Imported mailbox does not match.');
    // The PDS makes a blob permanent only when it already has a referencing record.
    for (const [cid, size] of blobs) {
      const raw = await readMessage(from, cid, size);
      const { blob } = await (await to('repo.uploadBlob', {}, raw, 'message/rfc822')).json();
      check(blob?.ref?.$link === cid, 'Destination rejected the message bytes.');
      await readMessage(to, cid, size);
    }
    await checkSource();
  }
  return { messages, blobs: blobs.size };
}

if (import.meta.main) {
  try {
    const mode = process.argv[2];
    check(!process.stdin.isTTY && process.argv.length === 3 && ['--check', '--copy'].includes(mode),
      'Use --check or --copy with a private pipe from the migration client.');
    const result = await transferMailbox(await json(process.stdin), mode === '--copy');
    console.log(JSON.stringify({ mode, ...result }));
  } catch (err) {
    console.error(err instanceof TransferError ? err.message : 'Could not verify the transfer.');
    console.error('Stop the move. Keep the source account active.');
    process.exitCode = 1;
  }
}
