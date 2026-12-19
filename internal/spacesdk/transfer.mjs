import { isDeepStrictEqual } from 'node:util';
import { json } from 'node:stream/consumers';
import { cidForRawBytes, enumBlobRefs, isTypedBlobRef } from '@atproto/lex-data';
import { readRepoStar, readSpaceMetaStar } from '@atproto/space';

const personal = ['mailbox/primary', 'calendar/primary', 'calendarPersonal/personal', 'contacts/personal', 'filePersonal/private'];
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

async function inspect(archive, space, did, writer) {
  const repo = await readRepoStar([archive]);
  try {
    return await inspectRecords(repo, space, did, writer);
  } finally {
    await repo[Symbol.asyncDispose]();
  }
}

async function inspectRecords(repo, space, did, writer) {
  const { commit } = repo;
  check(commit.space === space && commit.repo === did && commit.rev === writer.repoRev &&
    Buffer.from(commit.data).equals(writer.data), 'Space metadata and records disagree.');
  const blobs = new Map();
  let messages = 0;
  // The SDK checks the record set against the commit only after the last record.
  for await (const { collection, record } of repo.records) {
    // Private files use chunk records. Never send file data to the mail blob endpoint.
    if (!space.endsWith('/email.atmos.mailbox/primary') || collection !== 'email.atmos.message') {
      check(enumBlobRefs(record).next().done, 'Unsupported blob in a personal Space.');
      continue;
    }
    const { raw } = record;
    check(isTypedBlobRef(raw) && raw.mimeType === 'message/rfc822' && raw.size > 0 &&
      raw.size <= 10 * 1024 * 1024, 'Invalid message blob.');
    blobs.set(raw.ref.toString(), raw.size);
    messages++;
  }
  return { commit, blobs, messages };
}

async function prepare(from, to, did, name) {
  const [kind] = name.split('/');
  const spaceType = 'email.atmos.' + kind;
  const space = `at:space/${did}/email.atmos.${name}`;
  const target = { space, repo: did };

  async function list(pds) {
    const result = await (await pds('space.listSpaces', { spaceDid: did, spaceType })).json();
    check(Array.isArray(result.spaces) && !result.cursor, 'Could not check all Spaces.');
    return result.spaces;
  }
  async function checkEmpty() {
    const entries = await list(to);
    if (kind === 'mailbox') check(!entries.length, 'Destination already has a mailbox.');
    check(!entries.some(entry => entry.space === space), 'Destination already has a personal Space.');
  }
  await checkEmpty();
  if (kind !== 'mailbox' && !(await list(from)).some(entry => entry.space === space)) {
    return {
      async checkSource() {
        check(!(await list(from)).some(entry => entry.space === space), 'Source gained a personal Space.');
      },
    };
  }
  const meta = await bytes(await from('space.exportSpaceMeta', { space }), 1024 * 1024);
  const { policy, policyState, writers, space: uri } = await readSpaceMetaStar([meta]);
  check(uri === space && isDeepStrictEqual(policy, privatePolicy) && !policyState.length &&
    (writers.length === 0 || (writers.length === 1 && writers[0].did === did)), 'Expected a private, single-owner Space.');

  async function importMeta() {
    // Import replaces the entire Space. Recheck each target immediately before writing.
    await checkEmpty();
    await to('space.importSpaceMeta', {}, meta, star);
  }
  // Before the first write, the PDS has a policy but no repository to export.
  if (!writers.length) {
    async function verifyEmpty(pds) {
      const entry = (await list(pds)).find(entry => entry.space === space);
      check(entry && entry.repoRev === undefined && entry.data === undefined, 'Could not verify an empty Space.');
    }
    return {
      name, messages: 0, blobs: 0,
      checkSource: () => verifyEmpty(from),
      async write() {
        await importMeta();
        await verifyEmpty(to);
      },
    };
  }
  const archive = await bytes(await from('space.getRepo', target), 100 * 1024 * 1024);
  const { commit, blobs, messages } = await inspect(archive, space, did, writers[0]);
  const hash = Buffer.from(commit.data).toString('base64').replace(/=+$/, '');
  async function checkSource() {
    const { commit: latest } = await (await from('space.getLatestCommit', target)).json();
    check(latest.repo === did && latest.space === space && latest.rev === commit.rev &&
      latest.data?.$bytes === hash, 'Source ' + kind + ' changed.');
  }
  async function readMessage(pds, cid, size) {
    const raw = await bytes(await pds('space.getBlob', { ...target, cid }), size);
    check(raw.length === size && (await cidForRawBytes(raw)).toString() === cid, 'Message bytes changed.');
    return raw;
  }
  await checkSource();
  for (const [cid, size] of blobs) await readMessage(from, cid, size);
  async function write() {
    await importMeta();
    await to('space.importRepo', {}, archive, star);
    const saved = (await list(to)).find(entry => entry.space === space);
    check(saved?.data?.$bytes === hash, 'Imported ' + kind + ' does not match.');
    // The PDS makes a blob permanent only when it already has a referencing record.
    for (const [cid, size] of blobs) {
      const raw = await readMessage(from, cid, size);
      const { blob } = await (await to('repo.uploadBlob', {}, raw, 'message/rfc822')).json();
      check(blob?.ref?.$link === cid, 'Destination rejected the message bytes.');
      await readMessage(to, cid, size);
    }
  }
  return { name, messages, blobs: blobs.size, checkSource, write };
}

export async function transferMailbox({ did, source, destination }, copy = false, request = fetch, all = false) {
  check(/^did:plc:[a-z2-7]{24}$/.test(did) && source.origin !== destination.origin,
    'Expected one PLC DID and two different PDSs.');
  check(source.accessJwt !== destination.accessJwt, 'Each PDS needs its own account session.');
  const from = client(source, request);
  const to = client(destination, request);
  async function checkAccounts() {
    const old = await (await from('server.getSession')).json();
    const next = await (await to('server.getSession')).json();
    check(old.did === did && old.active === true && next.did === did && next.active === false &&
      next.status === 'deactivated', 'Expected the same account, active only on the source.');
  }
  await checkAccounts();
  const plans = [];
  for (const name of all ? personal : [personal[0]]) plans.push(await prepare(from, to, did, name));
  for (const plan of plans) await plan.checkSource();
  const present = plans.filter(plan => plan.write);
  if (copy) {
    for (const plan of present) {
      await checkAccounts();
      await plan.write();
    }
    for (const plan of plans) await plan.checkSource();
  }
  const { messages, blobs } = plans[0];
  return { messages, blobs, ...(all && { spaces: present.map(plan => plan.name) }) };
}

if (import.meta.main) {
  try {
    const mode = process.argv[2];
    const all = process.argv[3] === '--all';
    check(!process.stdin.isTTY && process.argv.length === (all ? 4 : 3) && ['--check', '--copy'].includes(mode),
      'Use --check or --copy and optional --all with a private pipe from the migration client.');
    const result = await transferMailbox(await json(process.stdin), mode === '--copy', fetch, all);
    console.log(JSON.stringify({ mode, ...result }));
  } catch (err) {
    console.error(err instanceof TransferError ? err.message : 'Could not verify the transfer.');
    console.error('Stop the move. Keep the source account active.');
    process.exitCode = 1;
  }
}
