import { readSync, writeSync } from 'node:fs';
import { once } from 'node:events';
import { isMainThread, parentPort, Worker, workerData } from 'node:worker_threads';

const inputFD = 3;
const maxHeader = 128 * 1024;
const maxChunk = 64 * 1024;

function readExact(buffer) {
  for (let offset = 0; offset < buffer.length;) {
    const size = readSync(inputFD, buffer, offset, buffer.length - offset, null);
    if (!size) throw new Error('truncated frame');
    offset += size;
  }
}

function readSize() {
  const size = Buffer.alloc(4);
  readExact(size);
  return size.readUInt32BE();
}

function readHeader() {
  const buffer = Buffer.alloc(maxHeader);
  for (let size = 0; size < buffer.length; size++) {
    if (!readSync(inputFD, buffer, size, 1, null)) throw new Error('truncated header');
    if (buffer[size] === 10) return JSON.parse(buffer.subarray(0, size));
  }
  throw new Error('oversized header');
}

const hasOnlyKeys = (value, expected) => value && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).length === expected.length && expected.every(key => Object.hasOwn(value, key));

function writeMessage(value) {
  const data = Buffer.from(`${JSON.stringify(value)}\n`);
  for (let offset = 0; offset < data.length;) {
    offset += writeSync(1, data, offset, data.length - offset);
  }
}

// Each body is a sequence of length-prefixed chunks followed by a zero length.
async function runWithBody(run, input, session) {
  let ended = false;
  function* chunks() {
    while (!ended) {
      const size = readSize();
      if (size > maxChunk) throw new Error('oversized body chunk');
      if (size === 0) {
        ended = true;
        return;
      }
      const chunk = Buffer.alloc(size);
      readExact(chunk);
      yield chunk;
    }
  }
  const result = await run(input, chunks(), session);
  for (const _ of chunks()) {
    // Consume the rest of the frame if the operation did not read the body.
  }
  return result;
}

async function serveCall() {
  // The loader of a bundle started on stdin records the globals before any
  // bundle code runs. zod, used by the SDK's lexicon schemas, registers these
  // two on purpose.
  const globals = new Set([...(workerData?.globals ?? Object.getOwnPropertyNames(globalThis)), '__zod_globalConfig', '__zod_globalRegistry']);
  const { run } = await import('./sdk.mjs');
  const now = Date.now;
  async function call() {
    // Loading the SDK must not add globals. Fail before reading any call data.
    if (Object.getOwnPropertyNames(globalThis).some(name => !globals.has(name))) throw new Error('SDK added a global');
    const first = readHeader();
    if (!hasOnlyKeys(first, ['phase', 'input'])) throw new Error('invalid call');
    if (first.phase === 'call') {
      if (first.input.now !== undefined) Date.now = () => first.input.now;
      writeMessage({ phase: 'result', result: await runWithBody(run, first.input) });
      return;
    }
    if (first.phase !== 'prepare' || first.input?.action !== 'prepareRead') throw new Error('invalid prepare phase');
    const session = {};
    writeMessage(await run(first.input, [], session));
    const response = readHeader();
    if (response.phase === 'abort' && hasOnlyKeys(response, ['phase'])) {
      writeMessage({ phase: 'aborted' });
      return;
    }
    if (!hasOnlyKeys(response, ['phase', 'headers']) || response.phase !== 'response' || !Array.isArray(response.headers)) {
      throw new Error('invalid response phase');
    }
    const result = await runWithBody(run, { action: 'verifyRead', phase: 'response', headers: response.headers }, session);
    writeMessage({ phase: 'verified', result });
  }
  for (;;) {
    const [start] = await once(parentPort, 'message');
    try { await call(); } finally { Date.now = now; }
    if (!start?.reuse) return;
    parentPort.postMessage({ completed: start.id });
  }
}

// Runs first in each fresh isolate of a bundle started on stdin. The bundle
// runs as the body of a compiled function, so its top-level names stay local,
// and its first statement makes it strict. It may load only the built-in
// modules it uses.
function loadBundle(require) {
  const { Script } = require('node:vm');
  const { workerData } = require('node:worker_threads');
  const builtins = new Set(['crypto', 'node:buffer', 'node:crypto', 'node:events', 'node:fs', 'node:worker_threads']);
  // Taken before any bundle code runs; serveCall checks against it.
  workerData.globals = Object.getOwnPropertyNames(globalThis);
  const script = new Script(workerData.source, { filename: 'spaces-sdk.js', cachedData: workerData.cache });
  // Kept in this isolate's own copy of workerData, so tests can check that
  // calls, not only the startup check, load from the cache.
  workerData.cacheRejected = script.cachedDataRejected;
  script.runInThisContext()(name => {
    if (!builtins.has(name)) throw new Error('module not allowed');
    return require(name);
  });
  return script;
}

async function checkCache(load) {
  const { createRequire } = await import('node:module');
  const { parentPort } = await import('node:worker_threads');
  const script = load(createRequire(process.execPath));
  // Let the SDK import finish. No start message is sent to this isolate, so
  // it cannot read a call. Cache only compiled code, never its module state.
  await new Promise(resolve => setImmediate(resolve));
  parentPort.postMessage({ rejected: script.cachedDataRejected, cache: script.createCachedData() });
}

async function serve() {
  // Only the main thread loads these, so isolates need not be allowed them.
  let entry = process.argv.length > 1 ? (await import('node:url')).pathToFileURL(process.argv[1]) : undefined;
  let workerData;
  // A bundle started on stdin has no file to reopen in the new isolate.
  if (!entry) {
    const bytes = Buffer.alloc(readSize());
    readExact(bytes);
    const source = `(function(require) {\n${bytes.toString('utf8')}\n})`;
    workerData = { source };
    let codeCache = 'off';
    if (process.env.COMAIL_SPACES_ISOLATE_TUNING !== 'off') {
      // A startup-only isolate extends the cache to functions compiled during
      // SDK initialization. Each call still initializes its own module state.
      const { Script } = await import('node:vm');
      const cache = new Script(source, { filename: 'spaces-sdk.js' }).createCachedData();
      // Check acceptance where the cache is used: in a worker isolate.
      // Pipe its output like a call isolate's: inheriting stdout would set up
      // process.stdout, which makes fd 1 non-blocking for every later write.
      const check = new Worker(new URL(`data:text/javascript,${encodeURIComponent(`(${checkCache})(${loadBundle})`)}`), { workerData: { source, cache }, execArgv: ['--permission'], stdout: true, stderr: true });
      check.stdout.resume();
      check.stderr.resume();
      // A check that fails or exits without an answer counts as rejected:
      // calls then compile in full instead of the worker failing.
      const [result] = await Promise.race([once(check, 'message'), once(check, 'exit').then(() => [undefined])]).catch(() => []);
      await check.terminate();
      codeCache = result?.rejected === false && result.cache instanceof Uint8Array ? 'accepted' : 'rejected';
      if (codeCache === 'accepted') workerData.cache = result.cache;
    }
    // Report once, before the first call, whether isolates use the cache.
    writeMessage({ phase: 'ready', codeCache });
    // A module entry, unlike an eval'd script, defines no require or other
    // CommonJS globals the SDK could reach.
    const loader = `import { createRequire } from 'node:module';\n(${loadBundle})(createRequire(process.execPath));`;
    entry = new URL(`data:text/javascript,${encodeURIComponent(loader)}`);
  }
  // Unleased calls get a fresh isolate. A leased isolate is terminated by
  // the end frame before this manager can return to the Go pool.
  const load = () => {
    // execArgv replaces the parent's flags, so the isolate needs its own
    // --permission. Without --allow-worker it cannot start workers either.
    const worker = new Worker(entry, { workerData, execArgv: ['--permission'], stdout: true, stderr: true });
    worker.stdout.resume();
    worker.stderr.resume();
    // A spare that fails while idle fails the next call, not the process.
    return { worker, exit: once(worker, 'exit').catch(() => [1]) };
  };
  let next = load();
  const start = Buffer.alloc(1);
  let leaseKey;
  let leaseCalls = 0;
  const { randomBytes, createHmac } = await import('node:crypto');
  try {
    while (readSync(inputFD, start, 0, 1, null)) {
      const marker = String.fromCharCode(start[0]);
      if (marker === 'L') {
        if (leaseKey) throw new Error('lease already active');
        // stdout is write-only in the isolate. This key never travels on fd 3,
        // which a compromised leased isolate could read between calls.
        leaseKey = randomBytes(32);
        leaseCalls = 0;
        writeMessage({ phase: 'lease', key: leaseKey.toString('hex') });
        continue;
      }
      if (!['>', '+', '<'].includes(marker)) throw new Error('invalid call start');
      let nonce;
      if (marker === '>') {
        if (leaseKey) throw new Error('lease still active');
        nonce = Buffer.alloc(26);
        readExact(nonce);
        if (!/^[A-Z2-7]{26}$/.test(nonce)) throw new Error('invalid call nonce');
      } else {
        if (!leaseKey) throw new Error('no lease');
        nonce = createHmac('sha256', leaseKey).update(marker + ++leaseCalls).digest('hex').slice(0, 32);
      }
      const current = next;
      if (marker === '<') {
        await current.worker.terminate();
      } else if (marker === '+') {
        // This token orders completions; the stdout completion nonce stays
        // private to the manager. Go retains the worker until lease cleanup.
        const id = leaseCalls;
        const completed = once(current.worker, 'message');
        current.worker.postMessage({ reuse: true, id });
        const result = await Promise.race([completed, current.exit.then(() => { throw new Error('worker exited'); })]);
        if (!hasOnlyKeys(result[0], ['completed']) || result[0].completed !== id) throw new Error('invalid completion');
      } else {
        current.worker.postMessage('start');
        const [status] = await current.exit;
        if (status !== 0) throw new Error('worker failed');
      }
      writeMessage({ phase: 'done', nonce: nonce.toString() });
      if (marker === '<') { leaseKey.fill(0); leaseKey = undefined; }
      if (marker !== '+') next = load();
    }
  } finally {
    await next.worker.terminate();
  }
}

(isMainThread ? serve() : serveCall()).catch(() => {
  // Upstream errors can include record paths or credentials. Never forward them.
  process.exitCode = 1;
});
