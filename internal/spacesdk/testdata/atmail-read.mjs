import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { P256Keypair } from '@atproto/crypto';
import { lexParse, lexStringify } from '@atproto/lex-json';
import { createRecordMacHeaders, createSpaceCredential, decapsulate,
  parseMacRequest, serializeRecord } from '@atproto/space';

const input = lexParse(readFileSync(process.argv[2], 'utf8'));
const issuer = await P256Keypair.create();
const kem = await P256Keypair.create();
const repos = new Map();
for (const [repo, values] of Object.entries(input.records)) {
  const records = await Promise.all(values.map(async ({ rkey, value }) => ({
    ...await serializeRecord('network.atmail.delivery', rkey, value), value,
  })));
  records.sort((a, b) => a.rkey.localeCompare(b.rkey));
  repos.set(repo, records);
}
function send(response, body, headers = {}, status = 200) {
  const data = Buffer.isBuffer(body) ? body : Buffer.from(lexStringify(body));
  response.writeHead(status, { 'content-type': 'application/json', ...headers });
  response.end(data);
}
let page = 0;
const authority = createServer(async (request, response) => {
  try {
    if (request.url === '/xrpc/com.atproto.space.authorizeSpaceSync') {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      const body = JSON.parse(Buffer.concat(chunks));
      if (body.space !== input.space || body.delegationToken !== 'synthetic') throw new Error('wrong exchange');
      return send(response, { credential: await createSpaceCredential({
        iss: input.authority, sub: input.space, keyId: body.credentialKey, keypair: issuer,
      }) });
    }
    const url = new URL(request.url, 'http://localhost');
    if (url.pathname !== '/xrpc/com.atproto.space.listWriters' || url.searchParams.get('space') !== input.space ||
      url.searchParams.has('repo') || request.method !== 'GET') throw new Error('wrong authority target');
    return send(response, input.pages[page++]);
  } catch {
    send(response, { error: 'InvalidRequest' }, {}, 400);
  }
});
const writer = createServer(async (request, response) => {
  try {
    const url = new URL(request.url, 'http://localhost');
    const source = repos.get(url.searchParams.get('repo'));
    if (!source || url.searchParams.get('space') !== input.space || request.method !== 'GET') throw new Error('wrong writer target');
    if (input.mode === 'unavailable') return send(response, { error: 'RepoNotFound' }, {}, 503);
    const repo = url.searchParams.get('repo');
    const collection = 'network.atmail.delivery';
    const uri = rkey => `${input.space}/${repo}/${collection}/${rkey}`;
    if (url.searchParams.get('collection') !== collection) throw new Error('wrong collection');
    if (url.pathname === '/xrpc/com.atproto.space.listRecords') {
      if (url.searchParams.get('excludeValues') !== 'true') throw new Error('values requested');
      const cursor = url.searchParams.get('cursor');
      const start = cursor ? source.findIndex(record => uri(record.rkey) === cursor) + 1 : 0;
      const limit = Number(url.searchParams.get('limit'));
      const records = source.slice(start, start + limit);
      return send(response, { records: records.map(({ rkey, cid }) => ({ collection, rkey, cid: cid.toString() })),
        ...(records.length === limit ? { cursor: uri(records.at(-1).rkey) } : {}) });
    }
    if (url.pathname === '/xrpc/com.atproto.space.getRecord') {
      const record = source.find(record => record.rkey === url.searchParams.get('rkey'));
      if (!record) throw new Error('missing record');
      const mac = parseMacRequest(request.headers['accept-signature'], 'atproto-space-record');
      const headers = createRecordMacHeaders(uri(record.rkey), record.cid, { ...mac, sharedSecret: decapsulate(kem, mac.keyShare) }).headers;
      if (input.mode === 'bad-mac') {
        for (const name of Object.keys(headers)) if (name.toLowerCase() === 'signature') delete headers[name];
      }
      return send(response, { uri: uri(record.rkey), cid: record.cid.toString(), value: record.value }, headers);
    }
    throw new Error('unexpected method');
  } catch {
    send(response, { error: 'InvalidRequest' }, {}, 400);
  }
});
await new Promise(resolve => authority.listen(0, '127.0.0.1', resolve));
await new Promise(resolve => writer.listen(0, '127.0.0.1', resolve));
process.stdout.write(JSON.stringify({ authorityOrigin: `http://127.0.0.1:${authority.address().port}`,
  writerOrigin: `http://127.0.0.1:${writer.address().port}`, issuer: issuer.did(), kem: kem.did() }) + '\n');
