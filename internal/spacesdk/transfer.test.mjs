import test from 'node:test';
import assert from 'node:assert/strict';
import { cidForRawBytes } from '@atproto/lex-data';
import { RepoCommit, serializeRecord, writeRepoStar, writeSpaceMetaStar } from '@atproto/space';
import { transferMailbox, migratePersonalSpaces } from './transfer.mjs';

const did = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa';
const space = `at:space/${did}/email.atmos.mailbox/primary`;
const source = { origin: 'https://old.example', accessJwt: 'old' };
const destination = { origin: 'https://new.example', accessJwt: 'new' };
const raw = Buffer.from('Subject: before\r\n\r\nMail\r\n');
const ref = await cidForRawBytes(raw);
const message = await serializeRecord('email.atmos.message', 'example', {
  $type: 'email.atmos.message', raw: { $type: 'blob', ref, size: raw.length, mimeType: 'message/rfc822' },
});
const rev = '3m3jn2yc3pk2a';
const commit = RepoCommit.fromRecords([message]).toCommit({ repo: did, space, rev });
const data = { $bytes: Buffer.from(commit.data).toString('base64').replace(/=+$/, '') };
const policy = { $type: 'com.atproto.memberspace.policy', publicRead: false, publicWrite: false,
  publishPolicy: false, publishMembers: false };
const archive = Buffer.concat(await Array.fromAsync(writeRepoStar(commit, [message])));

function fixture(options = {}) {
  const writes = [];
  let reads = 0;
  let lists = 0;
  async function request(url, init) {
    const old = url.origin === source.origin;
    assert.equal(init.redirect, 'error');
    assert.equal(init.headers.authorization, old ? 'Bearer old' : 'Bearer new');
    const method = url.pathname.split('.').at(-1);
    if (init.method === 'POST') {
      assert.equal(url.origin, destination.origin);
      writes.push(method);
    }
    switch (method) {
      case 'getSession':
        return Response.json(old ? { did, active: true } :
          { did, active: false, status: 'deactivated', ...options.session });
      case 'listSpaces':
        if (!writes.includes('importRepo')) {
          const exists = options.existing || (++lists > 1 && options.appeared);
          return Response.json({ spaces: exists ? [{ space }] : [] });
        }
        return Response.json({ spaces: [{ space, data: options.badImport ? {} : data }] });
      case 'exportSpaceMeta':
        return new Response(Buffer.concat(await Array.fromAsync(writeSpaceMetaStar({
          space, policy, policyState: [], writers: [{ did, repoRev: rev, spaceRev: rev, data: commit.data }],
          ...options.meta,
        }))));
      case 'getRepo':
        return new Response(archive);
      case 'getLatestCommit':
        return Response.json({ commit: { ...commit, data, rev: ++reads > 1 && options.changed ? 'changed' : rev } });
      case 'getBlob':
        assert.equal(url.searchParams.get('cid'), ref.toString());
        return new Response(options.corrupt || (!old && options.badReadback) ? Buffer.from('wrong') : raw);
      case 'uploadBlob':
        assert.deepEqual(Buffer.from(init.body), raw);
        return Response.json({ blob: { ref: { $link: options.badReceipt ? 'bad' : ref.toString() } } });
      case 'importRepo':
        assert.deepEqual(Buffer.from(init.body), options.archive ?? archive);
        return new Response();
      case 'importSpaceMeta':
        return new Response();
      default:
        assert.fail(method);
    }
  }
  return { request, writes, run: (copy = true) => transferMailbox({ did, source, destination }, copy, request) };
}

test('check reads the message without writing, copy verifies the imported mailbox', async () => {
  const { writes, run } = fixture();
  assert.deepEqual(await run(false), { messages: 1, blobs: 1 });
  assert.deepEqual(writes, []);
  assert.deepEqual(await run(), { messages: 1, blobs: 1 });
  assert.deepEqual(writes, ['importSpaceMeta', 'importRepo', 'uploadBlob']);
});

test('never writes to a different account, a live mailbox or an existing Space', async () => {
  for (const options of [{ session: { did: 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb' } },
    { session: { active: true } }, { existing: true }, { appeared: true }, { meta: { space: space + '2' } },
    { meta: { policy: { ...policy, publicRead: true } } }, { corrupt: true }]) {
    const { run, writes } = fixture(options);
    await assert.rejects(run());
    assert.deepEqual(writes, []);
  }
});

test('stop before import if the source changes', async () => {
  const { run, writes } = fixture({ changed: true });
  await assert.rejects(run(), /Source mailbox changed/);
  assert.deepEqual(writes, []);
});

test('require the saved record hash, upload receipt and message readback', async () => {
  await assert.rejects(fixture({ badImport: true }).run(), /Imported mailbox/);
  await assert.rejects(fixture({ badReceipt: true }).run(), /rejected the message/);
  await assert.rejects(fixture({ badReadback: true }).run(), /Message bytes changed/);
});

test('never forwards one provider token to both origins', async () => {
  let called = false;
  await assert.rejects(transferMailbox({ did, source, destination: { ...destination, accessJwt: source.accessJwt } },
    true, () => { called = true; }));
  assert.equal(called, false);
});

test('reject credentials in URLs and non-HTTPS hosts before making a request', async () => {
  for (const origin of ['http://old.example', 'https://me@old.example', destination.origin]) {
    let called = false;
    await assert.rejects(transferMailbox({ did, source: { ...source, origin }, destination }, true,
      () => { called = true; }));
    assert.equal(called, false);
  }
});

test('copy all personal Spaces only after checking the last target', async () => {
  const names = ['mailbox/primary', 'calendar/primary', 'calendarPersonal/personal', 'contacts/personal', 'filePersonal/private'];
  const repos = new Map();
  for (const name of names) {
    const uri = 'at:space/' + did + '/email.atmos.' + name;
    const collection = 'email.atmos.' + name.split('/')[0] + '.example';
    const records = uri === space ? [message] : [await serializeRecord(collection, 'example', { $type: collection, value: name })];
    const commit = RepoCommit.fromRecords(records).toCommit({ repo: did, space: uri, rev });
    const data = { $bytes: Buffer.from(commit.data).toString('base64').replace(/=+$/, '') };
    const meta = Buffer.concat(await Array.fromAsync(writeSpaceMetaStar({
      space: uri, policy, policyState: [], writers: [{ did, repoRev: rev, spaceRev: rev, data: commit.data }],
    })));
    repos.set(uri, { meta, archive: Buffer.concat(await Array.fromAsync(writeRepoStar(commit, records))), data, commit });
  }
  const saved = new Map();
  const mail = fixture();
  let conflict = true;
  let active = false;
  let imports = 0;
  const empty = 'at:space/' + did + '/email.atmos.contacts/personal';
  const emptyMeta = Buffer.concat(await Array.fromAsync(writeSpaceMetaStar({
    space: empty, policy, policyState: [], writers: [],
  })));
  async function request(url, init) {
    const old = url.origin === source.origin;
    const uri = url.searchParams.get('space');
    const repo = repos.get(uri);
    if (!old && active && saved.size && url.pathname.endsWith('.getSession')) {
      return Response.json({ did, active: true });
    }
    switch (url.pathname.split('.').at(-1)) {
      case 'listSpaces': {
        const entries = old ? repos : conflict ? new Map([[...repos].at(-1)]) : saved;
        const spaces = Array.from(entries, ([space, { data }]) => ({ space, data }));
        if (old) spaces.push({ space: space + '-shared' });
        return Response.json({ spaces: spaces.filter(row => row.space.split('/')[2] === url.searchParams.get('spaceType')) });
      }
      case 'getRepo':
        assert.ok(repo.archive, 'must not request a nonexistent repository');
        return new Response(repo.archive);
      case 'exportSpaceMeta': return new Response(repo.meta);
      case 'getLatestCommit': return Response.json({ commit: { ...repo.commit, data: repo.data } });
      case 'importSpaceMeta':
        assert.equal(old, false);
        imports++;
        if (emptyMeta.equals(init.body)) saved.set(empty, repos.get(empty));
        assert.ok([...repos.values()].some(r => r.meta.equals(init.body)));
        return new Response();
      case 'importRepo': {
        assert.equal(old, false);
        const [name, imported] = [...repos].find(([, r]) => r.archive?.equals(init.body));
        saved.set(name, imported);
        return new Response();
      }
      default: return mail.request(url, init);
    }
  }
  const run = copy => transferMailbox({ did, source, destination }, copy, request, true);
  await assert.rejects(run(true), /already has/);
  assert.equal(saved.size, 0);
  assert.equal(imports, 0);
  conflict = false;
  assert.deepEqual(await run(false), { messages: 1, blobs: 1, spaces: names });
  assert.equal(saved.size, 0);
  assert.equal(imports, 0);
  active = true;
  await assert.rejects(run(true), /active only on the source/);
  assert.equal(imports, 1);
  active = false;
  saved.clear();
  assert.deepEqual(await run(true), { messages: 1, blobs: 1, spaces: names });
  assert.deepEqual(saved, repos);

  saved.clear();
  repos.get(empty).meta = emptyMeta;
  await assert.rejects(run(true), /empty/i);
  assert.equal(saved.size, 0);
  repos.set(empty, { meta: emptyMeta });
  assert.deepEqual(await run(true), { messages: 1, blobs: 1, spaces: names });
  assert.deepEqual(saved, repos);
});

// The metadata import commits on its own. The repo and each message can
// independently succeed even if the client never receives the response.
const importedRev = '3m3jn2yc3pk2b';
const imported = Buffer.concat(await Array.fromAsync(writeRepoStar({ ...commit, rev: importedRev }, [message])));

function migration(options = {}) {
  const mail = fixture({ archive: options.priorMove ? imported : archive });
  const writes = [];
  let stage = options.stage ?? 0;
  let attempts = 1;
  let sourceReads = 0;
  async function request(url, init) {
    const method = url.pathname.split('.').at(-1);
    const old = url.origin === source.origin;
    if (method === 'getSession' && old && options.status) {
      return new Response(null, { status: options.status, headers: options.headers });
    }
    if (method === 'getSession' && !old && attempts > 1 && options.activated) {
      return Response.json({ did, active: true });
    }
    if (method === 'listSpaces') {
      const mailbox = url.searchParams.get('spaceType') === 'email.atmos.mailbox';
      const entry = !old && stage === 1 ? { space } : {
        space, data: !old && options.conflict ? {} : data, repoRev: old && !options.priorMove ? rev : importedRev,
      };
      return Response.json({ spaces: mailbox && (old || stage) ? [entry] : [] });
    }
    if (old && method === 'exportSpaceMeta' && ++sourceReads > 1 && options.membershipChanged) {
      return fixture({ meta: { policy: { ...policy, publicRead: true } } }).request(url, init);
    }
    if (old && options.priorMove) {
      if (method === 'getRepo') return new Response(imported);
      if (method === 'getLatestCommit') return Response.json({ commit: { ...commit, rev: importedRev, data } });
    }
    if (!old && method === 'getRepo') return new Response(options.stale ? archive : imported);
    if (!old && method === 'getBlob' && options.lateConflict) options.conflict = true;
    if (!old && method === 'exportSpaceMeta' && (options.foreign || options.policyRace && stage === 1)) {
      return fixture({ meta: { policy: { ...policy, publicRead: true } } }).request(url, init);
    }
    if (!old && method === 'getBlob' && stage < 3) {
      return Response.json(options.blobError ?? { error: 'InvalidRequest', message: 'Blob not found' }, { status: 400 });
    }
    if (!old && method === 'getBlob' && options.corrupt) return new Response('bad');
    const result = await mail.request(url, init);
    if (init.method === 'POST') {
      writes.push(method);
      stage++;
      if (options.lost === method) throw new TypeError('request failed', { cause: { code: 'ECONNRESET' } });
    }
    return result;
  }
  return {
    writes, attempts: () => attempts,
    run: () => migratePersonalSpaces({ did, source, destination }, { request, sleep: async () => { attempts++; } }),
  };
}

test('automatic migration resumes after each lost response and a process restart without replaying writes', async () => {
  const steps = ['importSpaceMeta', 'importRepo', 'uploadBlob'];
  for (const lost of steps) {
    const job = migration({ lost });
    assert.deepEqual(await job.run(), { messages: 1, blobs: 1, spaces: ['mailbox/primary'] });
    assert.equal(job.attempts() > 1, true);
    assert.deepEqual(job.writes, steps);
    await job.run();
    assert.deepEqual(job.writes, steps);
  }
  const missing = migration({ stage: 2, blobError: { error: 'BlobNotFound' } });
  await missing.run();
  assert.deepEqual(missing.writes, ['uploadBlob']);
  for (const stage of [1, 2, 3]) {
    const job = migration({ stage });
    await job.run();
    assert.deepEqual(job.writes, steps.slice(stage));
  }
});

test('automatic migration stops on conflicts, corrupt bytes, activation or expired consent', async () => {
  for (const options of [{ membershipChanged: true }, { stage: 2, stale: true }, { stage: 2, conflict: true }, { stage: 1, foreign: true },
    { stage: 2, blobError: { error: 'InvalidRequest', message: 'Access denied' } },
    { status: 429, headers: { 'Retry-After': '600' } }, { stage: 3, lateConflict: true }, { stage: 3, corrupt: true }, { status: 401 }, { status: 403 }]) {
    const job = migration(options);
    await assert.rejects(job.run());
    assert.deepEqual(job.writes, []);
    assert.equal(job.attempts(), 1);
  }
  const race = migration({ policyRace: true });
  await assert.rejects(race.run(), /policy/);
  assert.deepEqual(race.writes, ['importSpaceMeta']);
  const job = migration({ activated: true, lost: 'importSpaceMeta' });
  await assert.rejects(job.run(), /active only on the source/);
  assert.deepEqual(job.writes, ['importSpaceMeta']);
});

test('automatic migration bounds retries during a provider outage', async () => {
  const job = migration({ status: 503 });
  await assert.rejects(job.run(), /503/);
  assert.equal(job.attempts(), 4);
  assert.deepEqual(job.writes, []);
});

test('a previously imported Space can move again before its first local edit', async () => {
  const job = migration({ priorMove: true });
  await job.run();
  assert.deepEqual(job.writes, ['importSpaceMeta', 'importRepo', 'uploadBlob']);
});

test('the migration client never gets provider diagnostics or credentials on failure', async () => {
  const request = async () => { throw new Error('private provider reply'); };
  await assert.rejects(migratePersonalSpaces({ did, source, destination }, { request }),
    { message: 'Could not verify the transfer.' });
});

// A mailbox and a file Space whose manifest stores the file as one blob.
const filesSpace = `at:space/${did}/email.atmos.filePersonal/private`;
const file = Buffer.from('Synthetic file bytes');
const fileRef = await cidForRawBytes(file);
const manifest = {
  $type: 'email.atmos.filePersonal.manifest', sha256: 'a'.repeat(64), size: file.length, mimeType: 'text/plain', chunks: [],
  raw: { $type: 'blob', ref: fileRef, size: file.length, mimeType: 'application/octet-stream' },
};

async function fileMove({ value = manifest, collection = value.$type, lost, sourceFile = file, savedFile } = {}) {
  const record = await serializeRecord(collection, 'manifest-example', value);
  const commit = RepoCommit.fromRecords([record]).toCommit({ repo: did, space: filesSpace, rev });
  const repos = new Map([[space, { commit: { ...RepoCommit.fromRecords([message]).toCommit({ repo: did, space, rev }) }, archive }],
    [filesSpace, { commit, archive: Buffer.concat(await Array.fromAsync(writeRepoStar(commit, [record]))) }]]);
  for (const [uri, repo] of repos) {
    repo.data = { $bytes: Buffer.from(repo.commit.data).toString('base64').replace(/=+$/, '') };
    repo.meta = Buffer.concat(await Array.fromAsync(writeSpaceMetaStar({
      space: uri, policy, policyState: [], writers: [{ did, repoRev: rev, spaceRev: rev, data: repo.commit.data }],
    })));
  }
  const sourceBlobs = new Map([[ref.toString(), raw], [fileRef.toString(), sourceFile]]);
  const saved = new Map();
  const uploads = [];
  async function request(url, init) {
    const old = url.origin === source.origin;
    const uri = url.searchParams.get('space');
    const repo = repos.get(uri);
    switch (url.pathname.split('.').at(-1)) {
      case 'getSession': return Response.json({ did, active: old, ...(!old && { status: 'deactivated' }) });
      case 'listSpaces': return Response.json({ spaces: [...repos].filter(([name]) => old || saved.has(name))
        .filter(([name]) => name.split('/')[2] === url.searchParams.get('spaceType'))
        .map(([name, { data }]) => ({ space: name, ...((old || saved.get(name).repo) && { data, repoRev: rev }) })) });
      case 'exportSpaceMeta': return new Response(repo.meta);
      case 'getRepo': return new Response(repo.archive);
      case 'getLatestCommit': return Response.json({ commit: { ...repo.commit, data: repo.data } });
      case 'getBlob': {
        const cid = url.searchParams.get('cid');
        const blob = old ? sourceBlobs.get(cid) : saved.get(uri).blobs.get(cid);
        return blob ? new Response(blob) : Response.json({ error: 'BlobNotFound' }, { status: 404 });
      }
      case 'importSpaceMeta':
        saved.set([...repos].find(([, r]) => r.meta.equals(init.body))[0], { blobs: new Map() });
        return new Response();
      case 'importRepo':
        saved.get([...repos].find(([, r]) => r.archive.equals(init.body))[0]).repo = true;
        return new Response();
      case 'uploadBlob': {
        const cid = (await cidForRawBytes(init.body)).toString();
        const isFile = cid === fileRef.toString();
        uploads.push([init.headers['content-type'], cid]);
        saved.get(isFile ? filesSpace : space).blobs.set(cid, isFile && savedFile || Buffer.from(init.body));
        if (lost && uploads.length === lost) throw new TypeError('request failed', { cause: { code: 'ECONNRESET' } });
        return Response.json({ blob: { ref: { $link: cid } } });
      }
      default: assert.fail(url.pathname);
    }
  }
  return { uploads, saved, run: () => migratePersonalSpaces({ did, source, destination }, { request, sleep: async () => {} }) };
}

test('automatic migration copies file blobs with their own type and resumes after a lost upload reply', async () => {
  const expected = [['message/rfc822', ref.toString()], ['application/octet-stream', fileRef.toString()]];
  for (const lost of [undefined, 1, 2]) {
    const job = await fileMove({ lost });
    assert.deepEqual(await job.run(), { messages: 1, blobs: 2, spaces: ['mailbox/primary', 'filePersonal/private'] });
    assert.deepEqual(job.uploads, expected);
    assert.deepEqual(job.saved.get(filesSpace).blobs.get(fileRef.toString()), file);
    await job.run();
    assert.deepEqual(job.uploads, expected);
  }
});

test('a missing or changed source file and an unexpected file blob stop before any write', async () => {
  for (const options of [{ sourceFile: null }, { sourceFile: Buffer.from('Changed file bytes!!') },
    { value: { ...manifest, size: file.length + 1 } },
    { value: { ...manifest, chunks: [{ rkey: 'chunk-example', sha256: 'a'.repeat(64), size: 1 }] } },
    { value: { ...manifest, raw: { ...manifest.raw, size: 35 * 1024 * 1024 + 1 } } },
    { value: { ...manifest, raw: { ...manifest.raw, size: 0 }, size: 0 } },
    { value: { ...manifest, preview: manifest.raw } },
    { value: { ...manifest, $type: 'email.atmos.filePersonal.file' } }]) {
    const job = await fileMove(options);
    await assert.rejects(job.run());
    assert.equal(job.saved.size, 0);
    assert.deepEqual(job.uploads, []);
  }
});

test('the new server must return the exact file bytes', async () => {
  await assert.rejects((await fileMove({ savedFile: Buffer.from('Changed file bytes!!') })).run(), /File bytes changed/);
});
