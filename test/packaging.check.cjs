// Consumers load @spin/core with require() as well as import: React Native
// code compiled to CommonJS, Jest, tsx on a non-"type: module" package. Every
// export must resolve both ways (Node 20.19+/22 can require() ESM).
const assert = require('node:assert/strict');
// Resolved through the package's own name (Node self-reference), so this
// exercises the real "exports" map exactly as a consumer would.
const req = (sub) => require(`@spin/core${sub}`);

(async () => {
  for (const [sub, fn] of [['', 'PayEnvelopeService'], ['/vault', 'encryptMessage'], ['/testing', 'payEnvelopeStoreConformance'], ['/approval', 'approveIntent'], ['/agent', 'SpinAgent'], ['/data', 'DataKeyService'], ['/data/reader', 'openDeliveredKey']]) {
    assert.equal(typeof req(sub)[fn], 'function', `require('@spin/core${sub}')`);
    assert.equal(typeof (await import(`@spin/core${sub}`))[fn], 'function', `import('@spin/core${sub}')`);
  }
  // The reader entry must run in a browser: nothing it loads may import a node: module.
  const fs = require('node:fs');
  const path = require('node:path');
  const seen = new Set();
  const walk = (file) => {
    if (seen.has(file)) return;
    seen.add(file);
    const src = fs.readFileSync(file, 'utf8');
    assert.doesNotMatch(src, /from\s+["']node:|require\(["']node:|\bBuffer\./, `${file} is not portable`);
    for (const m of src.matchAll(/from\s+["'](\.{1,2}\/[^"']+)["']/g)) walk(path.resolve(path.dirname(file), m[1]));
  };
  walk(path.resolve(__dirname, '../dist/data/reader.js'));
  console.log('packaging: require() and import() resolve every export');
})().catch((e) => { console.error(e); process.exit(1); });
