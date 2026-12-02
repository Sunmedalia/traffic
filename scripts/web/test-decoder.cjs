const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { gzipSync, deflateSync } = require('node:zlib');
const decoderSource = fs.readFileSync(path.join(__dirname, '../../cmd/traffic-console/web/decoder.js'), 'utf8');
const appSource = fs.readFileSync(path.join(__dirname, '../../cmd/traffic-console/web/app.js'), 'utf8');
const code = decoderSource.slice(decoderSource.indexOf("const utf8Out ="), decoderSource.indexOf('function hexDump('));
const context = vm.createContext({ TextDecoder, TextEncoder, Blob, DecompressionStream, atob });
vm.runInContext(code, context);
(async () => {
  context.input = 'a'.repeat(1 << 20) + '%20中文';
  assert.equal(vm.runInContext('utf8Out.decode(percentBytes(input, true))', context), 'a'.repeat(1 << 20) + ' 中文');
  for (const compressed of [gzipSync(Buffer.from('中文 payload')), deflateSync(Buffer.from('中文 payload'))]) {
    context.compressed = compressed;
    const result = await vm.runInContext("DECODERS.find(x => x.key === 'gzip').run(compressed)", context);
    assert.equal(new TextDecoder().decode(result), '中文 payload');
  }
  context.compressed = gzipSync(Buffer.alloc((16 << 20) + 1));
  assert(context.compressed.length < 1 << 20);
  await assert.rejects(vm.runInContext("DECODERS.find(x => x.key === 'gzip').run(compressed)", context), /16 MiB/);

  // Preview cap trims cleanly at a UTF-8 boundary without emitting U+FFFD.
  context.bigUtf8 = new TextEncoder().encode('中'.repeat(100000));
  const preview = vm.runInContext('previewUtf8(bigUtf8, 256 << 10)', context);
  assert.equal(preview.truncated, true);
  assert.equal(preview.text.includes('\uFFFD'), false);
  assert(Buffer.byteLength(preview.text, 'utf8') <= (256 << 10));

  // looksBinary samples a bounded prefix cleanly on large valid UTF-8 buffers.
  assert.equal(vm.runInContext('looksBinary(bigUtf8)', context), false);
  context.bigBin = new Uint8Array(128 << 10);
  context.bigBin.fill(0x01);
  assert.equal(vm.runInContext('looksBinary(bigBin)', context), true);

  // >4 KiB Hex (\xHH boundary with index 4095 landing on '\\') and JWT probes stay accurate.
  context.largeHexText = '   ' + '\\x42'.repeat(1200);
  assert.equal(context.largeHexText[4095], '\\');
  context.largeHexBytes = new TextEncoder().encode(context.largeHexText);
  assert.equal(vm.runInContext("decoderApplies(DECODERS.find(x => x.key === 'hex'), largeHexBytes, largeHexText)", context), true);
  const jwtHead = Buffer.from('{"alg":"HS256","typ":"JWT"}').toString('base64url');
  const jwtPayload = Buffer.from('{"sub":"alice","roles":"' + 'admin,'.repeat(900) + '"}').toString('base64url');
  context.largeJwtText = `${jwtHead}.${jwtPayload}.sig123456`;
  context.largeJwtBytes = new TextEncoder().encode(context.largeJwtText);
  assert(context.largeJwtText.length > 4096);
  assert.equal(vm.runInContext("decoderApplies(DECODERS.find(x => x.key === 'jwt'), largeJwtBytes, largeJwtText)", context), true);
  context.badJwtText = `${jwtHead}.${jwtPayload}.sig.extra`;
  context.badJwtBytes = new TextEncoder().encode(context.badJwtText);
  assert.equal(vm.runInContext("decoderApplies(DECODERS.find(x => x.key === 'jwt'), badJwtBytes, badJwtText)", context), false);

  // AbortController slot management & session/rules/decoder cleanup in app.js.
  const abortSection = appSource.slice(appSource.indexOf('const inflight ='), appSource.indexOf('async function request('));
  const appCtx = vm.createContext({ AbortController, Object });
  vm.runInContext(abortSection, appCtx);
  const aborted = vm.runInContext(`(() => {
    const s1 = beginRequest('rows');
    const s2 = beginRequest('rows');
    const firstAborted = s1.aborted && !s2.aborted;
    abortSessionRequests();
    const secondAborted = s2.aborted;
    const r1 = beginRequest('ruleHits');
    const r2 = beginRequest('ruleTest');
    abortRuleRequests();
    const rulesAborted = r1.aborted && r2.aborted;
    const s3 = beginRequest('detail');
    finishRequest('detail', s3);
    return firstAborted && secondAborted && rulesAborted && !inflight.detail && isAbortError({ name: 'AbortError' });
  })()`, appCtx);
  assert.equal(aborted, true);
  assert(appSource.includes('state.decoder = null;'), 'app.js must release state.decoder on close/switch');
  assert(appSource.includes('abortSessionRequests()'), 'app.js must abort in-flight session requests on leave/switch');
  assert(appSource.includes('leaveRules(true)'), 'app.js must abort and clear rules state on logout/401');

  console.log('Web decoder bounds, preview cap, AbortController and cleanup regression tests passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
