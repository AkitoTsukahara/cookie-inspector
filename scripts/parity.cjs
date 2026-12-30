const { inspect } = require('../target/js/cookie_inspector_wasm.js');
const { readFileSync } = require('node:fs');
const { execFileSync } = require('node:child_process');
const assert = require('node:assert/strict');

const input = readFileSync('fixtures/response.txt', 'utf8');
const policy = readFileSync('fixtures/policy.toml', 'utf8');
const url = 'https://app.example.org/login';
for (const options of [[], [url], [url, policy]]) {
  const args = ['inspect', '--format', 'json'];
  if (options.length) args.push('--url', url);
  if (options.length === 2) args.push('--policy', 'fixtures/policy.toml');
  const native = execFileSync('target/debug/cookie-inspector', args, {input, encoding:'utf8'});
  const wasm = inspect(input, ...options);
  assert(!native.includes('fixture-secret') && !wasm.includes('fixture-secret'));
  assert.deepEqual(JSON.parse(wasm), JSON.parse(native));
}
assert.throws(() => inspect('id=fixture-secret\0'), e => !String(e).includes('fixture-secret'));
console.log('CLI and WebAssembly outputs match for all fixture cases.');
