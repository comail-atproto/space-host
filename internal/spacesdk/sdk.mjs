import { P256Keypair } from '@atproto/crypto';
import { encode } from '@atproto/lex-cbor';
import { cidForCbor } from '@atproto/lex-data';
import { lexParse as parse } from '@atproto/lex-json';
import { p256 } from '@noble/curves/p256';
import { secp256k1 } from '@noble/curves/secp256k1';
import { COMMIT_MAC_PROFILE, RECORD_MAC_PROFILE, createSpaceSigHeaders, encapsulate,
  formatMacRequest, verifyCommit, verifyRecord,
  verifyRepoStar, verifySpaceToken } from '@atproto/space';

const b64 = value => Buffer.from(value).toString('base64');
const bytes = value => Buffer.from(value, 'base64');
const wireCommit = commit => ({ ...commit, data: b64(commit.data) });
const starCommitCID = async ({ ver, repo, space, rev, data }) =>
  (await cidForCbor(encode({ $type: 'atproto-space-repo', ver, repo, space, rev, data }))).toString();
// Fresh isolates rebuild the curves' default 8-bit base-point tables,
// thousands of point additions. A 4-bit table costs
// about an eighth of that, keeps the same constant-time steps and gives the
// same results. Reads sign with P-256, so build its table while the isolate
// preloads; secp256k1 builds its table on first use.
if (process.env.COMAIL_SPACES_ISOLATE_TUNING !== 'off') {
  p256.utils.precompute(4);
  secp256k1.Point.BASE.precompute(4);
}
const maximumRecords = 100_000;
const maximumRecordBytes = 64 * 1024 * 1024;

// All networking and origin checks stay in the Go transport. This process only
// applies the pinned SDK to bytes supplied over its private stdin pipe.
export async function run(input, body = [], session) {
  switch (input.action) {
    case 'sign': {
      const key = await P256Keypair.import(bytes(input.key));
      return (await createSpaceSigHeaders({ keypair: key, authorization: `Atproto-Space-Credential ${input.token}`, audience: input.audience })).headers;
    }
    case 'prepareRead': {
      if (typeof input.token !== 'string' || /[\r\n]/.test(input.token)) throw new Error('invalid credential');
      const paired = session !== undefined;
      const readAction = input.readAction;
      if (paired && (session.prepared || session.used ||
          !['commit', 'record', 'repo', 'repoOps'].includes(readAction) ||
          typeof input.repo !== 'string' || typeof input.space !== 'string' ||
          (readAction === 'record' ? typeof input.uri !== 'string' || input.uri === '' : input.uri !== undefined) ||
          (input.record !== undefined && input.record !== (readAction === 'record')))) {
        throw new Error('invalid private read target');
      }
      const headers = await run({ ...input, action: 'sign' });
      const want = await run({ ...input, action: 'encapsulate', record: paired ? readAction === 'record' : input.record });
      if (paired) {
        session.prepared = Object.freeze({
          action: readAction,
          repo: input.repo,
          space: input.space,
          uri: input.uri,
          keyShare: want.keyShare,
          secret: want.secret,
        });
        return { phase: 'prepared', headers, acceptSignature: want.header };
      }
      return { headers, ...want };
    }
    case 'verifyRead': {
      if (!session?.prepared || session.used || input.phase !== 'response' ||
          Object.keys(input).length !== 3 || !Object.hasOwn(input, 'headers')) {
        throw new Error('invalid private read response phase');
      }
      const prepared = session.prepared;
      session.used = true;
      session.prepared = undefined;
      return run({
        action: prepared.action,
        repo: prepared.repo,
        space: prepared.space,
        uri: prepared.uri,
        keyShare: prepared.keyShare,
        secret: prepared.secret,
        headers: input.headers,
      }, body);
    }
    case 'readResponse': {
      if (!['commit', 'record', 'repoOps', 'repo'].includes(input.readAction)) throw new Error('invalid read action');
      const response = await readResponse(body);
      return run({ ...input, action: input.readAction, headers: response.headers }, response.body);
    }
    case 'credential': {
      const { header, payload } = await verifySpaceToken('credential', input.token, {
        sub: input.space,
        getSigningKey: (issuer, refresh) => {
          if (issuer !== input.issuer) throw new Error('wrong credential issuer');
          return refresh ? input.freshKey : input.signingKey;
        },
      });
      if (payload.cnf.kid !== input.keyID || payload.aud !== undefined) throw new Error('wrong credential binding');
      // Comail's existing credential profile rejects extension assertions.
      if (Object.keys(header).some(key => !['alg', 'typ', 'kid'].includes(key)) ||
          Object.keys(payload).some(key => !['iss', 'sub', 'iat', 'exp', 'jti', 'cnf'].includes(key)) ||
          Object.keys(payload.cnf).some(key => key !== 'kid') || !Number.isSafeInteger(payload.iat) || payload.iat < 0 || !Number.isSafeInteger(payload.exp)) throw new Error('unsupported credential claims');
      return payload;
    }
    case 'encapsulate': {
      const { keyShare, sharedSecret } = await encapsulate(input.kem);
      return { header: formatMacRequest(input.record ? RECORD_MAC_PROFILE : COMMIT_MAC_PROFILE, keyShare), keyShare, secret: b64(sharedSecret) };
    }
    case 'commit': {
      const response = parse(await collect(body, 64 * 1024));
      verifyCommit(response.commit, { ...input, sharedSecret: bytes(input.secret), headers: new Headers(input.headers) });
      return wireCommit(response.commit);
    }
    case 'repoOps': {
      const { commit, cursor, ops } = parse(await collect(body, 2 * 1024 * 1024));
      verifyCommit(commit, { ...input, sharedSecret: bytes(input.secret), headers: new Headers(input.headers) });
      const page = Array.isArray(ops) && ops.length <= 1000 && ops.every(op => op && typeof op === 'object' &&
        Object.hasOwn(op, 'prev') && Object.hasOwn(op, 'cid')) ? ops : null;
      return {
        commit: wireCommit(commit), commitCID: await starCommitCID(commit),
        cursor: cursor === undefined || typeof cursor === 'string' ? cursor : '',
        ops: page?.map(({ rev, collection, rkey, cid, prev, value }) => ({
          rev, collection, rkey, cid, prev, value: value === undefined ? undefined : b64(encode(value)),
        })) ?? null,
      };
    }
    case 'record': {
      const encoded = await collect(body, 2 * 1024 * 1024);
      const record = parse(encoded);
      await verifyRecord(record, { uri: input.uri, keyShare: input.keyShare, sharedSecret: bytes(input.secret), headers: new Headers(input.headers) });
      return { uri: record.uri, cid: record.cid, value: b64(encode(record.value)) };
    }
    case 'legacyCommit': {
      // Most of the bundle is the legacy verifier; load it only for legacy calls.
      const { verifyCommit: verifyLegacyCommit } = await import('@comail/space-legacy');
      const commit = parse(input.commit);
      if (!await verifyLegacyCommit(commit, { space: input.space, author: input.repo, rev: commit.rev }, input.signingKey)) throw new Error('invalid legacy commit');
      return true;
    }
    case 'legacyRepo': {
      const { verifyRepoCar: verifyLegacyRepo } = await import('@comail/space-legacy');
      const source = await verifyLegacyRepo(body, { space: input.space, author: input.repo, didKey: input.signingKey, expectValues: true });
      const records = [];
      let size = 0;
      try {
        for await (const record of source.records) {
          const value = encode(record.record);
          size += value.length;
          if (size > maximumRecordBytes || records.length >= maximumRecords || record.record.$type !== record.collection) throw new Error('invalid or oversized legacy record');
          records.push({ collection: record.collection, rkey: record.rkey, cid: record.cid.toString(), value: b64(value) });
        }
      } finally { await source[Symbol.asyncDispose](); }
      return {
        commit: { ver: source.commit.ver, repo: input.repo, space: input.space, rev: source.commit.rev, data: b64(source.commit.hash) },
        commitCID: (await cidForCbor(encode(source.commit))).toString(), indexCID: (await cidForCbor(encode(source.index))).toString(), records,
      };
    }
    case 'repo': {
      const source = await verifyRepoStar(body, { ...input, sharedSecret: bytes(input.secret), headers: new Headers(input.headers) });
      const records = [];
      let size = 0;
      try {
        for await (const record of source.records) {
          const value = encode(record.record);
          size += value.length;
          if (size > maximumRecordBytes || records.length >= maximumRecords || record.record.$type !== record.collection) throw new Error('invalid or oversized record');
          records.push({ collection: record.collection, rkey: record.rkey, cid: record.cid.toString(), value: b64(value) });
        }
      } finally {
        await source[Symbol.asyncDispose]();
      }
      const commit = wireCommit(source.commit);
      const commitCID = (await cidForCbor(encode(source.commit))).toString();
      // Recovery retains two content identifiers in its existing sealed state.
      // STAR has no separate index root; the authenticated commit identifies it.
      return { commit, commitCID, indexCID: commitCID, records };
    }
    default: throw new Error('unknown SDK operation');
  }
}

async function collect(body, limit) {
  let size = 0;
  const chunks = [];
  for await (const chunk of body) {
    size += chunk.length;
    if (size > limit) throw new Error('response too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

// Headers have their own bounded frame in a paired call. Go-prepared reads
// retain that budget by putting a JSON header line before the streamed body.
async function readResponse(body) {
  const iterator = (async function* () { yield* body; })()[Symbol.asyncIterator]();
  const chunks = [];
  let size = 0;
  try {
    while (true) {
      const next = await iterator.next();
      if (next.done) throw new Error('missing response headers');
      const chunk = Buffer.from(next.value);
      const end = chunk.indexOf(10);
      const header = end < 0 ? chunk : chunk.subarray(0, end);
      size += header.length;
      if (size > 128 * 1024) throw new Error('response headers too large');
      chunks.push(header);
      if (end < 0) continue;
      const headers = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      return { headers, body: (async function* () {
        try {
          if (end + 1 < chunk.length) yield chunk.subarray(end + 1);
          for (let next = await iterator.next(); !next.done; next = await iterator.next()) yield next.value;
        } finally { await iterator.return(); }
      })() };
    }
  } catch (err) { await iterator.return(); throw err; }
}
