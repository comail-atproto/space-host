import { isDeepStrictEqual } from 'node:util';
import { setTimeout as delay } from 'node:timers/promises';
import { json } from 'node:stream/consumers';
import { cidForRawBytes, enumBlobRefs, isTypedBlobRef } from '@atproto/lex-data';
import { readRepoStar, readSpaceMetaStar } from '@atproto/space';

const personal = ['mailbox/primary', 'calendar/primary', 'calendarPersonal/personal', 'contacts/personal', 'filePersonal/private'];
const star = 'application/vnd.dasl.star';
const maxFileBytes = 35 * 1024 * 1024;
const privatePolicy = { $type: 'com.atproto.memberspace.policy', publicRead: false, publicWrite: false,
  publishPolicy: false, publishMembers: false };

// Provider errors, archive contents and session data must stay out of CLI output.
class TransferError extends Error {}
class TemporaryError extends TransferError {}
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
    if (!res.ok) {
      if (method === 'space.getBlob' && [400, 404].includes(res.status)) {
        // The stock PDS reports an indexed message with missing bytes as InvalidRequest.
        const { error, message } = JSON.parse((await bytes(res, 4096)).toString());
        if (error === 'BlobNotFound' || (error === 'InvalidRequest' && message === 'Blob not found')) return null;
      } else {
        await res.body?.cancel();
      }
      const message = `${method} failed (HTTP ${res.status}).`;
      if ([408, 429, 500, 502, 503, 504].includes(res.status)) {
        const error = new TemporaryError(message);
        const retry = res.headers.get('Retry-After');
        if (retry) error.wait = /^\d+$/.test(retry) ? Number(retry) * 1000 : Date.parse(retry) - Date.now();
        throw error;
      }
      throw new TransferError(message);
    }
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
    const { raw } = record;
    if (space.endsWith('/email.atmos.filePersonal/private') && collection === 'email.atmos.filePersonal.manifest' && raw) {
      check(isTypedBlobRef(raw) && raw.size > 0 && raw.size <= maxFileBytes && raw.size === record.size &&
        Array.isArray(record.chunks) && !record.chunks.length && [...enumBlobRefs(record)].length === 1,
        'Invalid file blob.');
      blobs.set(raw.ref.toString(), { size: raw.size, type: raw.mimeType });
      continue;
    }
    // Other records hold no blobs. Files in chunks move with their records.
    if (!space.endsWith('/email.atmos.mailbox/primary') || collection !== 'email.atmos.message') {
      check(enumBlobRefs(record).next().done, 'Unsupported blob in a personal Space.');
      continue;
    }
    check(isTypedBlobRef(raw) && raw.mimeType === 'message/rfc822' && raw.size > 0 &&
      raw.size <= 10 * 1024 * 1024, 'Invalid message blob.');
    blobs.set(raw.ref.toString(), { size: raw.size, type: raw.mimeType });
    messages++;
  }
  return { commit, blobs, messages };
}

async function prepare(from, to, did, name, auto) {
  const [kind] = name.split('/');
  const spaceType = 'email.atmos.' + kind;
  const space = `at:space/${did}/email.atmos.${name}`;
  const target = { space, repo: did };

  async function list(pds) {
    const result = await (await pds('space.listSpaces', { spaceDid: did, spaceType })).json();
    check(Array.isArray(result.spaces) && !result.cursor, 'Could not check all Spaces.');
    return result.spaces;
  }
  async function destination() {
    const entries = await list(to);
    const entry = entries.find(row => row.space === space);
    if (kind === 'mailbox') check(!entries.length || (auto && entry && entries.length === 1),
      'Destination already has a mailbox.');
    check(!entry || auto, 'Destination already has a personal Space.');
    return entry;
  }
  const existing = await destination();
  const source = auto || kind !== 'mailbox' ? (await list(from)).find(row => row.space === space) : null;
  if (kind !== 'mailbox' && !source) {
    check(!existing, 'Destination has an unexpected personal Space.');
    return {
      async checkSource() {
        check(!(await list(from)).some(entry => entry.space === space), 'Source gained a personal Space.');
        if (auto) check(!(await destination()), 'Destination gained a personal Space.');
      },
    };
  }
  const meta = await bytes(await from('space.exportSpaceMeta', { space }), 1024 * 1024);
  const metadata = await readSpaceMetaStar([meta]);
  const { policy, policyState, writers, space: uri } = metadata;
  check(uri === space && isDeepStrictEqual(policy, privatePolicy) && !policyState.length &&
    (writers.length === 0 || (writers.length === 1 && writers[0].did === did)), 'Expected a private, single-owner Space.');

  const hash = writers.length ? Buffer.from(writers[0].data).toString('base64').replace(/=+$/, '') : null;
  async function verifyPolicy() {
    if (!auto) return;
    const latest = await bytes(await from('space.exportSpaceMeta', { space }), 1024 * 1024);
    check(isDeepStrictEqual(await readSpaceMetaStar([latest]), metadata), 'Source policy or writers changed.');
  }

  // A PDS assigns its own revision on import. Match the record hash and private
  // policy, and require the original writer metadata before filling a missing repo.
  async function verifyDestination(entry, readRecords) {
    check(entry, 'Destination Space is missing.');
    const saved = await readSpaceMetaStar([await bytes(await to('space.exportSpaceMeta', { space }), 1024 * 1024)]);
    check(saved.space === space && isDeepStrictEqual(saved.policy, policy) && !saved.policyState.length &&
      saved.writers.length === writers.length, 'Destination policy or membership changed.');
    if (entry.repoRev === undefined && entry.data === undefined) {
      check(isDeepStrictEqual(saved.writers, writers), 'Destination has different writer metadata.');
      return !writers.length;
    }
    const writer = saved.writers[0];
    check(writer && writer.did === did && entry.repoRev &&
      (writer.repoRev === entry.repoRev || isDeepStrictEqual(saved.writers, writers)) &&
      Buffer.from(writer.data).equals(writers[0].data) && entry.data?.$bytes === hash,
      'Destination records differ from the source.');
    if (!readRecords) return true;
    // importRepo may keep the original writer revision and issue a local repo revision.
    const archive = await bytes(await to('space.getRepo', target), 100 * 1024 * 1024);
    await inspect(archive, space, did, { repoRev: entry.repoRev, data: writer.data });
    return true;
  }
  const complete = existing && await verifyDestination(existing, true);
  async function checkDestination() {
    check(await verifyDestination(await destination(), false), 'Destination records are missing.');
  }
  async function importMeta() {
    // Import replaces the entire Space. Recheck each target immediately before writing.
    const current = await destination();
    check(isDeepStrictEqual(current, existing), 'Destination changed during transfer.');
    if (current) {
      check(await verifyDestination(current, false) === complete, 'Destination changed during transfer.');
      return;
    }
    await to('space.importSpaceMeta', {}, meta, star);
    if (auto) {
      const created = await destination();
      check(created && created.repoRev === undefined && created.data === undefined,
        'Destination changed during metadata import.');
      await verifyDestination(created, false);
    }
  }
  // Before the first write, the PDS has a policy but no repository to export.
  if (!writers.length) {
    async function verifyEmpty(pds) {
      const entry = (await list(pds)).find(entry => entry.space === space);
      check(entry && entry.repoRev === undefined && entry.data === undefined, 'Could not verify an empty Space.');
    }
    return {
      name, messages: 0, blobs: 0, checkDestination,
      async checkSource() {
        await verifyPolicy();
        await verifyEmpty(from);
      },
      async write() {
        await importMeta();
        await verifyEmpty(to);
      },
    };
  }
  // An earlier import can leave the source writer at the previous server's
  // revision. Verify the local revision independently against the live commit.
  if (auto) check(source?.repoRev && source.data?.$bytes === hash, 'Source records disagree with metadata.');
  const archive = await bytes(await from('space.getRepo', target), 100 * 1024 * 1024);
  const { commit, blobs, messages } = await inspect(archive, space, did, {
    repoRev: auto ? source.repoRev : writers[0].repoRev, data: writers[0].data,
  });
  async function checkSource() {
    await verifyPolicy();
    const { commit: latest } = await (await from('space.getLatestCommit', target)).json();
    check(latest.repo === did && latest.space === space && latest.rev === commit.rev &&
      latest.data?.$bytes === hash, 'Source ' + kind + ' changed.');
  }
  const item = kind === 'mailbox' ? 'message' : 'file';
  async function readBlob(pds, cid, size) {
    const response = await pds('space.getBlob', { ...target, cid });
    if (!response && auto && pds === to) return null;
    check(response, `Missing ${item} bytes.`);
    const raw = await bytes(response, size);
    check(raw.length === size && (await cidForRawBytes(raw)).toString() === cid, `${item === 'file' ? 'File' : 'Message'} bytes changed.`);
    return raw;
  }
  if (!auto) await checkSource();
  for (const [cid, { size }] of blobs) await readBlob(from, cid, size);
  async function write() {
    await importMeta();
    if (!complete) {
      await to('space.importRepo', {}, archive, star);
      const saved = (await list(to)).find(entry => entry.space === space);
      check(saved?.data?.$bytes === hash && (!auto || await verifyDestination(saved, true)),
        'Imported ' + kind + ' does not match.');
    }
    // The PDS makes a blob permanent only when it already has a referencing record.
    for (const [cid, { size, type }] of blobs) {
      if (complete && await readBlob(to, cid, size)) continue;
      const raw = await readBlob(from, cid, size);
      const { blob } = await (await to('repo.uploadBlob', {}, raw, type)).json();
      check(blob?.ref?.$link === cid, `Destination rejected the ${item} bytes.`);
      check(await readBlob(to, cid, size), `Destination ${item} is missing.`);
    }
  }
  return { name, messages, blobs: blobs.size, checkSource, checkDestination, write };
}

export function transferMailbox(input, copy = false, request = fetch, all = false) {
  return transfer(input, { copy, request, all });
}

async function transfer({ did, source, destination }, { copy, request, all, auto }) {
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
  for (const name of all ? personal : [personal[0]]) plans.push(await prepare(from, to, did, name, auto));
  for (const plan of plans) await plan.checkSource();
  const present = plans.filter(plan => plan.write);
  if (copy) {
    for (const plan of present) {
      await checkAccounts();
      await plan.write();
    }
    for (const plan of plans) await plan.checkSource();
    if (auto) {
      for (const plan of present) await plan.checkDestination();
      await checkAccounts();
    }
  }
  const { messages } = plans[0];
  const blobs = present.reduce((sum, plan) => sum + plan.blobs, 0);
  return { messages, blobs, ...(all && { spaces: present.map(plan => plan.name) }) };
}

// Restart from both servers' verified state. Never blindly replay an import
// when the connection died after the provider might have committed it.
export async function migratePersonalSpaces(input, { request = fetch, sleep = delay } = {}) {
  for (let attempt = 0; ; attempt++) {
    try {
      return await transfer(input, { request, copy: true, all: true, auto: true });
    } catch (err) {
      const transient = err instanceof TemporaryError || err.name === 'TimeoutError' ||
        ['ECONNRESET', 'ETIMEDOUT', 'EAI_AGAIN', 'UND_ERR_SOCKET', 'UND_ERR_CONNECT_TIMEOUT'].includes(err.cause?.code);
      const wait = Math.max(500 * 2 ** attempt, err.wait ?? 0);
      if (!transient || attempt >= 3 || !Number.isFinite(wait) || wait > 30000) {
        throw err instanceof TransferError ? err : new TransferError('Could not verify the transfer.');
      }
      await sleep(wait);
    }
  }
}

if (import.meta.main) {
  try {
    const mode = process.argv[2];
    const all = process.argv[3] === '--all';
    check(!process.stdin.isTTY && process.argv.length === (all ? 4 : 3) &&
      (['--check', '--copy'].includes(mode) || (mode === '--auto' && !all)),
      'Use --auto, --check or --copy with a private pipe from the migration client.');
    const input = await json(process.stdin);
    const result = mode === '--auto'
      ? await migratePersonalSpaces(input)
      : await transferMailbox(input, mode === '--copy', fetch, all);
    console.log(JSON.stringify({ mode, ...result }));
  } catch (err) {
    console.error(err instanceof TransferError ? err.message : 'Could not verify the transfer.');
    console.error('Stop the move. Keep the source account active.');
    process.exitCode = 1;
  }
}
