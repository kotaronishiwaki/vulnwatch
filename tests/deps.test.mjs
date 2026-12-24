// 依存ファイルの照合（functions/api/deps.js）と、それを売る有料APIの道筋（/api/v1/deps）の試験。ネットワーク不要。
//   node --test tests/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  parseFile, parsePnpmLock, parseYarnLock, parseRequirements, parseList, loadIndex, checkDeps, judge, run,
} from '../functions/api/deps.js';
import * as deps from '../functions/api/deps.js';
import { onRequest, b64 } from '../functions/api/v1/[[path]].js';
import { handle } from '../functions/mcp.js';

// 索引の見本（pipeline/osv.py が作る api/v1/pkgs.txt と同じ形）
const PKGS = [
  ['Packagist', 'demo/gateway', 'CVE-2099-0002', '7.5', '0', '0.03', 'GHSA-x', '[{"eq":"5.0.0"},{"eq":"5.2.6"}]', 'Demo Gateway'],
  ['PyPI', 'example-mail-server', 'CVE-2099-0003', '7.5', '0', '', 'PYSEC-1', '[{"si":"3.1","ei":"3.1.9"}]', 'Mail'],
  ['PyPI', 'odd-ranges', 'CVE-2099-0007', '8.0', '0', '', 'GHSA-z', '[{"si":"1.0","ee":"2.0"},{"partial":true}]', 'Partial'],
  ['npm', '@scope/lib', 'CVE-2099-0006', '8.1', '0', '', 'GHSA-y', '[{"si":"2.0.0","ee":"2.3.0"}]', 'Scoped'],
  ['npm', 'vite', 'CVE-2026-140097', '9.1', '1', '0.59', 'GHSA-p4f5-76q4-ffq7', '[{"si":"8.3.0","ee":"8.3.7"},{"si":"7.0.0","ee":"7.3.8"},{"si":"4.0.0","ee":"6.4.6"}]', 'Vite'],
].map((r) => r.join('\t')).join('\n') + '\n';
const META = JSON.stringify({ generated: '2099-01-01T00:00:00Z', source: 'test' });
const files = { 'deps.json': META, 'pkgs.txt': PKGS };
const read = async (n) => files[n] ?? null;

test('package-lock v3: dev flag, nested copies, workspaces and links', () => {
  const p = parseFile('package-lock.json', JSON.stringify({
    lockfileVersion: 3,
    packages: {
      '': { name: 'app' },
      'node_modules/vite': { version: '7.3.6', dev: true },
      'node_modules/a/node_modules/vite': { version: '6.3.5' },
      'node_modules/@scope/lib': { version: '2.1.0' },
      'node_modules/linked': { link: true, resolved: 'packages/linked' },
      'packages/linked': { name: 'linked', version: '1.0.0' },
      'node_modules/gitdep': { version: 'git+https://github.com/x/y.git#abc' },
    },
  }));
  assert.equal(p.ecosystem, 'npm');
  assert.deepEqual(p.deps.map((d) => d.name + '@' + d.version).sort(), ['@scope/lib@2.1.0', 'vite@6.3.5', 'vite@7.3.6']);
  assert.equal(p.deps.find((d) => d.version === '7.3.6').dev, true);
  assert.equal(p.skipped[0].name, 'gitdep');
});

test('package-lock v1 (nested dependencies)', () => {
  const p = parseFile('package-lock.json', JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: '1.0.0', dependencies: { vite: { version: '5.4.9', dev: true } } } } }));
  assert.deepEqual(p.deps.map((d) => d.name + '@' + d.version), ['a@1.0.0', 'vite@5.4.9']);
});

test('pnpm-lock v5, v6 and v9 keys', () => {
  const v5 = parsePnpmLock("lockfileVersion: 5.4\n\npackages:\n\n  /vite/5.4.9_react@18.2.0:\n    resolution: {}\n  /@scope/lib/2.1.0:\n    dev: false\n");
  assert.deepEqual(v5.deps.map((d) => d.name + '@' + d.version), ['vite@5.4.9', '@scope/lib@2.1.0']);
  const v6 = parsePnpmLock("lockfileVersion: '6.0'\n\npackages:\n\n  /vite@5.4.9(@types/node@20.0.0):\n    resolution: {}\n  /@scope/lib@2.1.0:\n    dev: false\n");
  assert.deepEqual(v6.deps.map((d) => d.name + '@' + d.version), ['vite@5.4.9', '@scope/lib@2.1.0']);
  const v9 = parsePnpmLock("lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      vite:\n        specifier: 7.3.6\n\npackages:\n\n  '@scope/lib@2.1.0':\n    resolution: {}\n\n  vite@7.3.6:\n    resolution: {}\n\nsnapshots:\n\n  vite@7.3.6(@types/node@20.0.0):\n    dependencies: {}\n");
  assert.deepEqual(v9.deps.map((d) => d.name + '@' + d.version), ['@scope/lib@2.1.0', 'vite@7.3.6']);
});

test('yarn.lock v1 and Berry', () => {
  const v1 = parseYarnLock('# yarn lockfile v1\n\n"@scope/lib@^2.0.0", "@scope/lib@^2.1.0":\n  version "2.1.0"\n  resolved "x"\n\nvite@^6.0.0:\n  version "6.3.5"\n');
  assert.deepEqual(v1.deps.map((d) => d.name + '@' + d.version), ['@scope/lib@2.1.0', 'vite@6.3.5']);
  const berry = parseYarnLock('__metadata:\n  version: 8\n\n"vite@npm:^7.0.0":\n  version: 7.3.6\n  resolution: "vite@npm:7.3.6"\n\n"app@workspace:.":\n  version: 0.0.0-use.local\n');
  assert.deepEqual(berry.deps.map((d) => d.name + '@' + d.version), ['vite@7.3.6']);
});

test('requirements.txt: only == pins are checked, others are listed as skipped', () => {
  const p = parseRequirements('aiohttp==3.9.0 \\\n    --hash=sha256:abc\nExample_Mail.Server[extra]==3.1.5 ; python_version>"3"\nrequests>=2\n-r base.txt\n');
  assert.deepEqual(p.deps.map((d) => d.name + '@' + d.version), ['aiohttp@3.9.0', 'Example_Mail.Server@3.1.5']);
  assert.equal(p.skipped.length, 1);
});

test('file type is detected from content when the name is missing', () => {
  assert.equal(parseFile('', '{"lockfileVersion":3,"packages":{}}').kind, 'package-lock.json');
  assert.equal(parseFile('', '{"content-hash":"x","packages":[]}').kind, 'composer.lock');
  assert.equal(parseFile('', 'version = 1\nrevision = 2\nrequires-python = ">=3.11"\n\n[[package]]\nname = "a"\nversion = "1.0"\n').kind, 'uv.lock');
  assert.equal(parseFile('', 'flask==3.0.0\n').kind, 'requirements.txt');
  assert.throws(() => parseFile('', 'hello'));
});

test('judge: affected, not affected, undetermined', () => {
  assert.equal(judge('7.3.6', [{ si: '7.0.0', ee: '7.3.8' }]).status, 'affected');
  assert.equal(judge('7.3.8', [{ si: '7.0.0', ee: '7.3.8' }]).status, 'not_affected');
  assert.equal(judge('8.0.0-beta.1', [{ si: '7.0.0', ee: '8.0.0' }]).status, 'affected');
  assert.equal(judge('1.5', [{ si: '1.0', ee: '2.0' }, { partial: true }]).status, 'affected');
  assert.equal(judge('2.5', [{ si: '1.0', ee: '2.0' }, { partial: true }]).status, 'undetermined');
  assert.equal(judge('9.9.9', [{}]).status, 'affected');  // 条件の無い範囲は、すべての版
});

test('checkDeps: names are normalized per ecosystem, and results carry the fix', () => {
  const idx = loadIndex(PKGS);
  const py = checkDeps(idx, parseRequirements('Example_Mail.Server==3.1.5\nodd.ranges==2.5\n'), 'https://example.com', { generated: 'g' });
  assert.equal(py.affected[0].cve, 'CVE-2099-0003');
  assert.equal(py.affected[0].fixed_in, null);  // last_affected だけの範囲には修正版が無い
  assert.equal(py.needs_review[0].cve, 'CVE-2099-0007');
  const npm = checkDeps(idx, parseList('npm', ['vite@7.3.6', 'vite@7.3.8', 'vite@5.4.9', '@scope/lib@2.1.0']), 'https://example.com', {});
  assert.deepEqual(npm.affected.map((a) => a.package + '@' + a.version + '>' + a.fixed_in), ['vite@7.3.6>7.3.8', 'vite@5.4.9>6.4.6', '@scope/lib@2.1.0>2.3.0']);
  assert.equal(npm.affected[0].url, 'https://example.com/v/CVE-2026-140097');
  assert.equal(npm.summary.affected_packages, 3);
  assert.equal(npm.packages[0].upgrade_to, '7.3.8');
  const comp = checkDeps(idx, parseList('Packagist', ['Demo/Gateway@v5.2.6', 'demo/gateway@5.2.7']), 'x', {});
  assert.equal(comp.affected.length, 1);
});

test('run: errors are returned as messages, and nothing is guessed', async () => {
  assert.match((await run(read, 'x', { filename: 'package-lock.json', content: 'not json' })).error, /Could not read/);
  assert.match((await run(read, 'x', { ecosystem: 'cargo', packages: ['a@1'] })).error, /ecosystem/);
  assert.match((await run(read, 'x', { filename: 'requirements.txt', content: 'requests>=2\n' })).error, /No pinned/);
  assert.equal((await run(async () => null, 'x', { ecosystem: 'npm', packages: ['vite@7.3.6'] })).unavailable, true);
});

// ---------- 有料API（/api/v1/deps）としての動き ----------

const REQ = { scheme: 'exact', network: 'eip155:84532', amount: '10000', asset: '0xAsset', payTo: '0xPayTo', maxTimeoutSeconds: 60, extra: { name: 'USDC', version: '2' } };
const PAID = { ...files, 'meta.json': JSON.stringify({ site: 'Test', generated: '2099-01-01T00:00:00Z', count: 1, price: '0.01', currency: 'USDC', chain: 'Base Sepolia', facilitator: 'https://facilitator.test', requirements: REQ, log: true }) };

function env(map, kv) {
  return {
    ASSETS: { fetch: async (u) => { const n = new URL(u).pathname.replace('/api/v1/', ''); return map[n] === undefined ? new Response('', { status: 404 }) : new Response(map[n]); } },
    ...(kv ? { PAID_LOG: { put: async (k, v) => { kv.push([k, JSON.parse(v)]); } } } : {}),
  };
}
const LOCK = JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/vite': { version: '7.3.6' }, 'node_modules/left-pad': { version: '1.3.0' } } });
const post = (body, opt = {}) => new Request('https://example.com/api/v1/deps' + (opt.q ?? '?file=package-lock.json'), { method: 'POST', body, headers: opt.headers || {} });
const signature = () => b64({ x402Version: 2, accepted: REQ, payload: { signature: '0x1' } });

test('the lockfile check is not served for free: no /api/deps route, no MCP tool', async () => {
  assert.equal(deps.onRequest, undefined);
  assert.equal(deps.onRequestPost, undefined);
  const r = await handle({ jsonrpc: '2.0', id: 1, method: 'tools/list' }, read, 'https://example.com');
  assert.deepEqual(r.result.tools.map((t) => t.name), ['search_vulnerabilities', 'get_vulnerability']);
});

test('paid /api/v1/deps: asks for payment and reveals nothing before it', async () => {
  const res = await onRequest({ request: post(LOCK), env: env(PAID) });
  assert.equal(res.status, 402);
  const body = await res.json();
  assert.equal(body.resource.url, 'https://example.com/api/v1/deps');
  assert.equal(body.accepts[0].payTo, '0xPayTo');
  assert.ok(body.resource.description.length <= 440, 'facilitator rejects long descriptions');
  assert.equal(body.extensions.bazaar.info.input.method, 'GET');
  assert.ok(body.extensions.bazaar.info.input.queryParams.pkg);
  assert.equal(body.affected, undefined);  // 照合の結果は、支払いの前には出さない（見本は extensions の中だけ）
  assert.equal(body.packages, undefined);
  // 何も付けない要求（一覧の検査）にも、条件を見せる
  assert.equal((await onRequest({ request: new Request('https://example.com/api/v1/deps'), env: env(PAID) })).status, 402);
  assert.equal((await onRequest({ request: new Request('https://example.com/api/v1/deps?ecosystem=npm&pkg=vite@7.3.6'), env: env(PAID) })).status, 402);
  // 版が当たらなくても、名前が掲載中の件にあれば有料（402 か 200 かで、版の当たり外れが分からないようにする）
  assert.equal((await onRequest({ request: new Request('https://example.com/api/v1/deps?ecosystem=npm&pkg=vite@7.3.8'), env: env(PAID) })).status, 402);
});

test('paid /api/v1/deps: free answers (nothing listed, unreadable file, disabled)', async () => {
  let res = await onRequest({ request: new Request('https://example.com/api/v1/deps?ecosystem=npm&pkg=left-pad@1.3.0'), env: env(PAID) });
  assert.equal(res.status, 200);
  let body = await res.json();
  assert.equal(body.charged, false);
  assert.equal(body.summary.listed_packages, 0);
  res = await onRequest({ request: post('not json'), env: env(PAID) });
  assert.equal(res.status, 400);
  res = await onRequest({ request: new Request('https://example.com/api/v1/deps?ecosystem=cargo&pkg=a@1'), env: env(PAID) });
  assert.equal(res.status, 400);
  const off = { ...PAID }; delete off['deps.json'];
  assert.equal((await onRequest({ request: post(LOCK), env: env(off) })).status, 404);
  assert.equal((await onRequest({ request: new Request('https://example.com/api/v1/search', { method: 'POST', body: 'x' }), env: env(PAID) })).status, 405);
  const guide = await (await onRequest({ request: new Request('https://example.com/api/v1'), env: env(PAID) })).json();
  assert.equal(guide.endpoints[0].path, '/api/v1/deps');
  assert.ok(!(await (await onRequest({ request: new Request('https://example.com/api/v1'), env: env(off) })).json()).endpoints.some((e) => e.path === '/api/v1/deps'));
});

test('paid /api/v1/deps: returns the result only after settlement, and logs no file content', async () => {
  const calls = [];
  const real = globalThis.fetch;
  let settleOk = true;
  globalThis.fetch = async (u) => {
    const path = new URL(u).pathname;
    calls.push(path);
    if (path.endsWith('/verify')) return Response.json({ isValid: true, payer: '0xBuyer' });
    return Response.json(settleOk ? { success: true, transaction: '0xabcdef0123', network: REQ.network, payer: '0xBuyer' } : { success: false, errorReason: 'insufficient_funds' });
  };
  try {
    const kv = [];
    let res = await onRequest({ request: post(LOCK, { headers: { 'PAYMENT-SIGNATURE': signature() } }), env: env(PAID, kv) });
    assert.equal(res.status, 200);
    assert.deepEqual(calls, ['/verify', '/settle']);
    assert.ok(res.headers.get('PAYMENT-RESPONSE'));
    const body = await res.json();
    assert.equal(body.affected[0].fixed_in, '7.3.8');
    assert.equal(body.packages[0].upgrade_to, '7.3.8');
    assert.equal(kv.length, 1);
    assert.deepEqual(kv[0][1].query, { file: 'package-lock.json', ecosystem: 'npm', checked: 2 });
    assert.equal(kv[0][1].route, 'deps');
    assert.ok(!JSON.stringify(kv[0][1]).includes('left-pad'));
    // JSON の並びでも同じ
    res = await onRequest({ request: post(JSON.stringify({ ecosystem: 'npm', packages: ['vite@6.3.5'] }), { q: '', headers: { 'Content-Type': 'application/json', 'PAYMENT-SIGNATURE': signature() } }), env: env(PAID) });
    assert.equal((await res.json()).affected[0].fixed_in, '6.4.6');
    // 確定に失敗したら、結果を返さない
    settleOk = false;
    res = await onRequest({ request: post(LOCK, { headers: { 'PAYMENT-SIGNATURE': signature() } }), env: env(PAID) });
    assert.equal(res.status, 402);
    assert.equal((await res.json()).affected, undefined);
  } finally { globalThis.fetch = real; }
});
