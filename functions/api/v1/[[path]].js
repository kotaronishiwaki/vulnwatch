// AIエージェント向けの有料API（Cloudflare Pages Functions）。支払いは x402 v2（HTTP 402）。
//
//   GET /api/v1                      案内（無料）。使い方、料金、支払いの条件
//   GET /api/v1/search?q=nginx,redis 名前のどれかに関係しそうな件（有料）。q を省くと新しい順
//         &min=9                     CVSS 9.0 以上だけ（悪用確認済みはスコアにかかわらず入れる）
//         &only=kev                  悪用確認済みだけ
//         &limit=10                  返す件数（1〜25、既定 10）
//   GET /api/v1/cve/CVE-2026-0001    1件の記録（有料）
//   GET /api/v1/check?pkg=nginx@1.24.0,openssl@3.0.1
//                                    その版が影響を受けるかの判定（有料）。NVD の範囲と照合する。20組まで
//   GET /api/v1/changes?since=2026-12-01T00:00:00Z
//                                    その時刻より後に変わった件（有料。変化が無ければ無料）。&only=kev、&limit、&offset
//   POST /api/v1/deps?file=package-lock.json
//                                    依存ファイルの照合（有料）。本文に依存ファイルをそのまま入れる（curl --data-binary @package-lock.json）。
//                                    本文が JSON の {"ecosystem":"npm","packages":["vite@7.3.6", …]} でもよい。
//                                    GET /api/v1/deps?ecosystem=npm&pkg=vite@7.3.6,… でも同じ照合ができる。
//                                    範囲は OSV（GitHub Advisory Database、PyPI Advisory Database）。掲載中の件にどの依存の名前も出てこなければ無料。
//                                    config.json の deps.enabled が false なら 404（処理は ../deps.js）
//
// 支払いの流れ（x402 v2）:
//   1. PAYMENT-SIGNATURE ヘッダーの無い要求には 402 と PAYMENT-REQUIRED ヘッダー（条件のJSONをbase64にしたもの）を返す
//   2. 相手は条件に合わせて署名し、PAYMENT-SIGNATURE を付けて同じURLを取り直す
//   3. facilitator の /verify で署名を確かめ、/settle で送金を確定させてから、データと PAYMENT-RESPONSE を返す
// 署名の検証もチェーンへの送信も facilitator が行う。こちらは秘密鍵を持たず、何も保存しない。
//
// データは、サイト生成のときに作る api/v1/meta.json, index.txt, affected.txt, d/番号.jsonl（pipeline/paidapi.py）。
// /api/v1/ 以下はこの関数が先に受けるので、それらのファイルは外から直接は取れない。
// 無料枠は1回の処理時間が短いので、索引は文字列の検索だけで照合し、JSONに直すのは返す件だけにする。

import { parseWords } from '../../feed.js';
import { run as runDeps, MAX_BODY, MAX_DEPS } from '../deps.js';

const MAX_LIMIT = 25;    // 1回の応答に付ける記録の数
const MAX_CHANGES = 50;  // 変化の取得で、1回に返す件数
const MAX_PKGS = 20;     // バージョン照合で、1回に調べる「名前@版」の数
const ALNUM = /[a-z0-9]/;
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'PAYMENT-SIGNATURE, Content-Type',
  'Access-Control-Expose-Headers': 'PAYMENT-REQUIRED, PAYMENT-RESPONSE',
};

// JSON を base64 にする（日本語が入っても壊れないよう、UTF-8 のバイト列にしてから）
export function b64(obj) {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

export function unb64(text) {
  const s = atob(String(text).trim());
  const bytes = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i);
  return JSON.parse(new TextDecoder().decode(bytes));
}

function json(status, body, headers) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex', ...CORS, ...headers },
  });
}

// 索引から、条件に合う件を新しい順に limit 件まで選ぶ。返り値は [CVE番号, 分割ファイルの番号] の配列。
// 行の形: CVE番号 \t 分割ファイルの番号 \t スコア \t 悪用確認(0/1) \t 更新日時 \t 照合用の文（小文字）
export function search(index, words, min, onlyKev, limit) {
  const pass = (f) => {
    const kev = f[3] === '1';
    return f.length >= 4 && (!onlyKev || kev) && (kev || !min || parseFloat(f[2]) >= min);
  };
  const found = new Map();  // 行の先頭の位置 → 項目（条件に合わない行は null）
  if (!words.length) {  // 名前の指定が無いときは、上から順に見る
    let ls = 0;
    while (ls < index.length && found.size < limit) {
      let le = index.indexOf('\n', ls);
      if (le < 0) le = index.length;
      const f = index.slice(ls, le).split('\t', 4);
      if (pass(f)) found.set(ls, f);
      ls = le + 1;
    }
    return [...found.values()].map((f) => [f[0], f[1]]);
  }
  for (const w of words) {
    // 短い英数字の名前（go、git など）は、単語として現れたときだけ一致とする
    const short = w.length <= 4 && /^[a-z0-9]+$/.test(w);
    let n = 0;
    let i = index.indexOf(w);
    while (i >= 0 && n < limit) {
      const ls = index.lastIndexOf('\n', i) + 1;
      let le = index.indexOf('\n', i);
      if (le < 0) le = index.length;
      const hs = index.lastIndexOf('\t', le - 1) + 1;  // 照合用の文（最後の項目）の先頭
      if (hs <= ls || i < hs) {  // 照合用の文より前で当たった。照合用の文から探し直す
        i = index.indexOf(w, Math.max(i + 1, hs));
        continue;
      }
      const ok = !short || (!ALNUM.test(i > hs ? index[i - 1] : ' ') && !ALNUM.test(i + w.length < le ? index[i + w.length] : ' '));
      if (!ok) {
        i = index.indexOf(w, i + 1);
        continue;
      }
      if (!found.has(ls)) {
        const f = index.slice(ls, hs - 1).split('\t');
        found.set(ls, pass(f) ? f : null);
      }
      if (found.get(ls)) n++;
      i = index.indexOf(w, le);  // 次の行へ
    }
  }
  return [...found.entries()].filter((e) => e[1]).sort((a, b) => a[0] - b[0]).slice(0, limit).map((e) => [e[1][0], e[1][1]]);
}

// 索引から1件を探す。返り値は [CVE番号, 分割ファイルの番号]、無ければ null。
export function locate(index, id) {
  const key = id + '\t';
  const i = index.startsWith(key) ? 0 : index.indexOf('\n' + key);
  if (i < 0) return null;
  const s = i === 0 ? 0 : i + 1;
  const f = index.slice(s, index.indexOf('\n', s)).split('\t', 2);
  return [f[0], f[1]];
}

// 選んだ件の記録を、分割ファイルから取り出す（順番は picks のまま）
export async function records(read, picks) {
  const shards = new Map();
  for (const [, n] of picks) if (!shards.has(n)) shards.set(n, read('d/' + n + '.jsonl'));
  const out = [];
  for (const [id, n] of picks) {
    const text = await shards.get(n);
    if (!text) continue;
    const key = '{"id":"' + id + '"';
    const i = text.startsWith(key) ? 0 : text.indexOf('\n' + key);
    if (i < 0) continue;
    const s = i === 0 ? 0 : i + 1;
    out.push(JSON.parse(text.slice(s, text.indexOf('\n', s))));
  }
  return out;
}

// ---------- バージョンの比較と照合 ----------

const PRE = new Set(['alpha', 'beta', 'rc', 'pre', 'preview', 'dev', 'snapshot', 'milestone', 'a', 'b', 'm', 'cr']);

// 版の文字列を、数字と英字のかたまりに分ける。数字が1つも無ければ null（比べられない）。
export function vtokens(v) {
  const t = String(v).toLowerCase().replace(/^v(?=\d)/, '').match(/\d+|[a-z]+/g);
  return t && /\d/.test(t.join('')) ? t : null;
}

// a と b の前後。-1 / 0 / 1。比べられなければ null。
// 数字どうしは数として、英字どうしは文字として比べる。数字と英字なら数字が後（1.0.1 > 1.0.rc）。
// 片方が長いとき、余りが 0 だけなら同じ、数字なら長いほうが後、rc や beta などなら長いほうが前（1.0-rc1 < 1.0）、
// 末尾の英字1文字なら長いほうが後（1.1.1a > 1.1.1）。
export function vcmp(a, b) {
  const x = vtokens(a);
  const y = vtokens(b);
  if (!x || !y) return null;
  const num = (s) => /^\d/.test(s);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const p = x[i];
    const q = y[i];
    if (p === undefined || q === undefined) {
      const rest = p === undefined ? y.slice(i) : x.slice(i);
      const sign = p === undefined ? -1 : 1;  // 余りのあるほうが後なら、a から見てこの向き
      for (let k = 0; k < rest.length; k++) {
        const r = rest[k];
        if (num(r)) { if (/[1-9]/.test(r)) return sign; continue; }
        // 1文字（a、b、m）は、後ろに数字が続くときだけ正式版より前とみなす（1.0a1 < 1.0）。続かなければ修正版の印（1.1.1a > 1.1.1）
        const pre = PRE.has(r) && (r.length > 1 || (rest[k + 1] !== undefined && num(rest[k + 1])));
        return pre ? -sign : sign;
      }
      return 0;
    }
    if (num(p) && num(q)) {
      const m = p.replace(/^0+(?=\d)/, '');
      const n = q.replace(/^0+(?=\d)/, '');
      if (m.length !== n.length) return m.length < n.length ? -1 : 1;
      if (m !== n) return m < n ? -1 : 1;
    } else if (num(p) !== num(q)) {
      return num(p) ? 1 : -1;
    } else if (p !== q) {
      return p < q ? -1 : 1;
    }
  }
  return 0;
}

// 版 v が範囲 r に入るか。true / false。比べられなければ null。
// r は eq（ちょうど）、si（以上）、se（より後）、ei（以下）、ee（より前）の組み合わせ。条件が無ければ、すべての版が対象。
export function inRange(v, r) {
  const tests = [['eq', (c) => c === 0], ['si', (c) => c >= 0], ['se', (c) => c > 0], ['ei', (c) => c <= 0], ['ee', (c) => c < 0]];
  let unknown = false;
  for (const [k, ok] of tests) {
    if (r[k] === undefined) continue;
    const c = vcmp(v, r[k]);
    if (c === null) unknown = true;
    else if (!ok(c)) return false;
  }
  return unknown ? null : true;
}

export function rangeText(r) {
  const s = [];
  if (r.eq !== undefined) s.push('= ' + r.eq);
  if (r.si !== undefined) s.push('>= ' + r.si);
  if (r.se !== undefined) s.push('> ' + r.se);
  if (r.ei !== undefined) s.push('<= ' + r.ei);
  if (r.ee !== undefined) s.push('< ' + r.ee);
  return s.join(', ') || 'all versions';
}

// 「名前@版,名前@版」を読む。名前は「開発元:製品」でもよい。形が誤っていれば null。
export function parsePkgs(raw) {
  const out = [];
  for (const part of String(raw || '').split(',')) {
    const s = part.trim();
    if (!s) continue;
    const at = s.lastIndexOf('@');
    if (at <= 0 || at === s.length - 1) return null;
    let name = s.slice(0, at).trim().toLowerCase();
    const version = s.slice(at + 1).trim();
    let vendor = null;
    const m = /^([^:/]+)[:/](.+)$/.exec(name);
    if (m) { vendor = m[1].trim().replace(/[\s-]+/g, '_'); name = m[2].trim(); }
    if (!name || name.length > 80 || version.length > 40 || /[\s\t]/.test(version) || /[\t\n\r]/.test(name)) return null;
    out.push({ package: s.slice(0, at).trim(), name, vendor, version });
  }
  return out.length && out.length <= MAX_PKGS ? out : null;
}

// バージョン照合用の索引から、1つの「名前@版」に関係する件を判定する。
// 行の形: 製品 \t 開発元 \t CVE番号 \t 分割ファイルの番号 \t スコア \t 悪用確認(0/1) \t 範囲が不完全か(0/1) \t 範囲のJSON
// 製品の識別子はCPEの形（小文字、空白は _）。名前は、空白やハイフンを _ に直した形でも探す。
export function check(text, pkg) {
  const names = new Set([pkg.name, pkg.name.replace(/\s+/g, '_'), pkg.name.replace(/[\s-]+/g, '_'), pkg.name.replace(/[\s_]+/g, '-')]);
  const products = new Map();  // 「開発元 製品」→ {vendor, product}
  const found = new Map();     // CVE番号 → 判定（該当を優先）
  const rank = { affected: 2, undetermined: 1, not_affected: 0 };
  for (const name of names) {
    const key = name + '\t';
    let i = text.startsWith(key) ? 0 : text.indexOf('\n' + key);
    if (i < 0) continue;
    if (i > 0) i += 1;
    while (i < text.length && text.startsWith(key, i)) {
      let le = text.indexOf('\n', i);
      if (le < 0) le = text.length;
      const f = text.slice(i, le).split('\t');
      i = le + 1;
      if (f.length < 8 || (pkg.vendor && f[1] !== pkg.vendor)) continue;
      products.set(f[1] + ' ' + f[0], { vendor: f[1], product: f[0] });
      let ranges = [];
      try { ranges = JSON.parse(f[7]); } catch (e) { ranges = []; }
      let status = f[6] === '1' ? 'undetermined' : 'not_affected';
      let hit = null;
      for (const r of ranges) {
        const ok = inRange(pkg.version, r);
        if (ok === true) { hit = r; break; }
        if (ok === null) status = 'undetermined';
      }
      if (hit) status = 'affected';
      const prev = found.get(f[2]);
      if (!prev || rank[status] > rank[prev.status]) {
        found.set(f[2], { id: f[2], shard: f[3], score: parseFloat(f[4]) || 0, kev: f[5] === '1', status, vendor: f[1], product: f[0], range: hit });
      }
    }
  }
  const all = [...found.values()];
  const affected = all.filter((x) => x.status === 'affected').sort((a, b) => (b.kev - a.kev) || (b.score - a.score));
  const undetermined = all.filter((x) => x.status === 'undetermined').map((x) => x.id);
  return {
    package: pkg.package, version: pkg.version,
    status: !products.size ? 'unknown_product' : affected.length ? 'affected' : undetermined.length ? 'undetermined' : 'not_affected',
    matched_products: [...products.values()], checked: all.length, affected, undetermined,
  };
}

// 索引の上から、since より後に更新された件を選ぶ（索引は更新の新しい順）。返り値は {total, picks}。
export function changes(index, since, onlyKev, offset, limit) {
  const picks = [];
  let total = 0;
  let ls = 0;
  while (ls < index.length) {
    let le = index.indexOf('\n', ls);
    if (le < 0) le = index.length;
    const f = index.slice(ls, le).split('\t', 5);
    ls = le + 1;
    if (f.length < 5) continue;
    if (!(f[4] > since)) break;
    if (onlyKev && f[3] !== '1') continue;
    if (total >= offset && picks.length < limit) picks.push([f[0], f[1]]);
    total++;
  }
  return { total, picks };
}

// ---------- 案内と、x402 の一覧（Bazaar）に載せるための説明 ----------

// 402 の応答に付け、相手が支払いに写して facilitator へ届ける。info は呼び方と応答の見本、schema は info の形（JSON Schema）。
const SERVICE = { serviceName: 'Zeijaku Vulnerability Watch', tags: ['security', 'vulnerability', 'cve', 'kev', 'cvss'] };
const SCOPE = 'Covers CVEs with CVSS 7.0+ or confirmed exploitation (CISA KEV), from NVD, CISA KEV, JVN iPedia and EPSS; updated hourly.';
const ABOUT = {
  search: 'Search high-severity (CVSS 7.0+) and actively exploited (CISA KEV) vulnerabilities by product, vendor or library name. ' +
    'Returns CVE records with CVSS, EPSS, KEV status, affected products and version ranges, the official English description and a Japanese summary. ' +
    'Data comes from NVD, CISA KEV, JVN iPedia and EPSS and is updated hourly.',
  cve: 'Look up one vulnerability by CVE id. Returns the CVSS score and vector, EPSS, CISA KEV status, affected products and version ranges, ' +
    'update history, the official English description and a Japanese summary. Covers CVEs with CVSS 7.0+ or confirmed exploitation; ' +
    'unknown ids return 404 without charge.',
  check: 'Check whether specific product versions are affected by known vulnerabilities. Send up to 20 name@version pairs; each is matched ' +
    'against NVD affected-version ranges and returned as affected, not_affected or undetermined, with the matched range and the first fixed version. ' +
    SCOPE + ' Unknown products return 404 without charge.',
  changes: 'List vulnerabilities that were added or changed after a given time: new CVEs, newly confirmed exploitation (CISA KEV), score changes. ' +
    'Suited to periodic monitoring. ' + SCOPE + ' Returns 200 without charge when nothing changed.',
  deps: 'Check a project\'s installed dependencies (npm, PyPI, Packagist) for vulnerable versions. POST a lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock, ' +
    'requirements.txt, Pipfile.lock, poetry.lock, uv.lock, composer.lock) or send name@version pairs; returns only the dependencies whose version is in an affected range, ' +
    'with the CVE, CVSS, exploitation status, the matched range and the version to upgrade to. Ranges come from the GitHub Advisory Database and the PyPI Advisory Database (via OSV). ' +
    SCOPE + ' Returns 200 without charge when no dependency has a listed advisory.',
};
const PATHS = { search: '/api/v1/search', check: '/api/v1/check', changes: '/api/v1/changes', deps: '/api/v1/deps' };
const DEPS_FILES = 'package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock, requirements.txt (== pins only), Pipfile.lock, poetry.lock, uv.lock, composer.lock';

// 依存ファイルの照合の見本。dmeta は api/v1/deps.json（pipeline/osv.py が、実際に該当する組み合わせを1つ入れる）
function depsExample(meta, dmeta, origin) {
  const c = (dmeta && dmeta.example) || { ecosystem: 'npm', package: 'vite', version: '7.3.6', fixed_in: '7.3.8', id: 'CVE-2026-0001', cvss: 9.1, exploited: false };
  const hit = {
    package: c.package, version: c.version, cve: c.id, cvss: c.cvss === undefined ? null : c.cvss, exploited: !!c.exploited,
    url: origin + '/v/' + c.id, matched_range: '>= ' + c.version + ', < ' + c.fixed_in, fixed_in: c.fixed_in,
  };
  return {
    ecosystem: c.ecosystem, pkg: c.package + '@' + c.version,
    output: {
      generated: meta.generated, file: 'list', ecosystem: c.ecosystem, checked: 1,
      summary: { listed_packages: 1, affected_packages: 1, affected: 1, needs_review: 0, skipped: 0 },
      packages: [{ package: c.package, version: c.version, cves: [c.id], exploited: !!c.exploited, max_cvss: hit.cvss, upgrade_to: c.fixed_in }],
      affected: [hit], needs_review: [], skipped: [],
    },
  };
}

function checkExample(meta, origin) {
  const c = meta.example_check || { package: 'nginx', version: '1.24.0', vendor: 'f5', id: 'CVE-2026-0001' };
  const range = c.fixed_in ? '>= ' + c.version + ', < ' + c.fixed_in : 'all versions';
  const hit = { ...(meta.example || { id: c.id, url: origin + '/v/' + c.id }), matched: { vendor: c.vendor, product: c.package, range }, fixed_in: c.fixed_in || null };
  return {
    pkg: c.package + '@' + c.version,
    output: {
      generated: meta.generated,
      results: [{ package: c.package, version: c.version, status: 'affected', matched_products: [{ vendor: c.vendor, product: c.package }], checked: 1, affected: [hit], undetermined: [] }],
    },
  };
}

export function bazaar(meta, route, cveId, origin, dmeta) {
  const ex = meta.example || null;
  const str = { type: 'string' };
  const input = { type: 'http', method: 'GET' };
  const props = { type: { type: 'string', const: 'http' }, method: { type: 'string', enum: ['GET'] } };
  const qp = (example, properties, required) => {
    input.queryParams = example;
    props.queryParams = { type: 'object', properties, ...(required ? { required } : {}) };
  };
  let out;
  if (route === 'cve') {
    input.pathParams = { id: cveId };
    props.pathParams = { type: 'object', properties: { id: { type: 'string', description: 'CVE id, e.g. ' + ((ex && ex.id) || 'CVE-2026-0001') } }, required: ['id'] };
    out = ex;
  } else if (route === 'check') {
    const c = checkExample(meta, origin);
    qp({ pkg: c.pkg }, { pkg: { ...str, description: 'Comma-separated name@version pairs, up to ' + MAX_PKGS + '. The name is a product name (CPE style, e.g. nginx, log4j, http_server) or vendor:product (e.g. apache:http_server).' } }, ['pkg']);
    out = c.output;
  } else if (route === 'deps') {
    // 一覧には GET の形（名前@版の並び）で載せる。依存ファイルを POST する形は、案内（/api/v1）と説明に書く
    const d = depsExample(meta, dmeta, origin);
    qp({ ecosystem: d.ecosystem, pkg: d.pkg }, {
      ecosystem: { ...str, enum: ['npm', 'PyPI', 'Packagist'], description: 'Package ecosystem of the names in pkg.' },
      pkg: { ...str, description: 'Comma-separated installed versions as name@version, e.g. vite@7.3.6,@babel/core@7.24.0. To check a whole lockfile, POST it to this URL instead (see ' + origin + '/api/v1).' },
    }, ['ecosystem', 'pkg']);
    out = d.output;
  } else if (route === 'changes') {
    qp({ since: '2026-12-01T00:00:00Z', only: 'kev' }, {
      since: { ...str, description: 'ISO 8601 time. Items updated after this are returned. Defaults to 24 hours ago.' },
      only: { ...str, enum: ['kev'], description: 'Return only items with confirmed exploitation.' },
      limit: { ...str, description: 'Number of items, 1-' + MAX_CHANGES + ' (default 25).' },
      offset: { ...str, description: 'Skip this many items (for paging; newest first).' },
    });
    out = ex && { generated: meta.generated, since: '2026-12-01T00:00:00Z', total: 1, offset: 0, count: 1, more: false, items: [ex] };
  } else {
    qp({ q: 'nginx,postgresql', min: '9', limit: '5' }, {
      q: { ...str, description: 'Comma-separated names (product, vendor, library or CVE id); matches any. Omit to list the newest.' },
      min: { ...str, description: 'Minimum CVSS score, 0-10. Exploited items are always included.' },
      only: { ...str, enum: ['kev'], description: 'Return only items with confirmed exploitation.' },
      limit: { ...str, description: 'Number of items, 1-' + MAX_LIMIT + ' (default 10).' },
    });
    out = ex && { generated: meta.generated, query: { q: ['nginx', 'postgresql'], min: 9, only: null, limit: 5 }, count: 1, items: [ex] };
  }
  const ext = {
    info: { input, ...(out ? { output: { type: 'json', example: out } } : {}) },
    schema: {
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      type: 'object',
      properties: {
        input: { type: 'object', properties: props, required: ['type', 'method'], additionalProperties: false },
        output: { type: 'object', properties: { type: { type: 'string' }, example: { type: 'object' } }, required: ['type'] },
      },
      required: ['input'],
    },
  };
  if (route === 'cve') ext.routeTemplate = '/api/v1/cve/:id';
  return ext;
}

function describe(meta, origin, dmeta) {
  const r = meta.requirements;
  const c = checkExample(meta, origin);
  return {
    name: meta.site + ' API',
    description: 'Vulnerabilities (CVE) with CVSS 7.0+ or confirmed exploitation (CISA KEV), with affected-version ranges and Japanese summaries. Sources: NVD, CISA KEV, JVN iPedia, EPSS. Updated hourly.',
    generated: meta.generated,
    items: meta.count,
    items_with_version_ranges: meta.with_ranges,
    payment: {
      protocol: 'x402', x402Version: 2, price: meta.price + ' ' + meta.currency + ' per request', chain: meta.chain,
      scheme: r.scheme, network: r.network, asset: r.asset, amount: r.amount, payTo: r.payTo,
      note: 'Request without PAYMENT-SIGNATURE returns 402 with the PAYMENT-REQUIRED header. You are charged only for 200 responses that carry PAYMENT-RESPONSE.',
    },
    endpoints: [
      ...(dmeta ? [{
        method: 'POST', path: '/api/v1/deps', paid: true,
        summary: 'Which of my dependencies are vulnerable? Send a lockfile; get back only the dependencies whose installed version is affected, with the version to upgrade to.',
        body: 'The dependency file as-is (pass its name in ?file=), or JSON {"ecosystem":"npm","packages":["name@version", ...]}. GET with ?ecosystem=npm&pkg=name@version,... also works for short lists.',
        files: DEPS_FILES,
        ecosystems: dmeta.ecosystems || [],
        limits: { max_bytes: MAX_BODY, max_dependencies: MAX_DEPS },
        usage: 'curl --data-binary @package-lock.json "' + origin + '/api/v1/deps?file=package-lock.json"  (returns 402; resend the same request with PAYMENT-SIGNATURE)',
        example: origin + '/api/v1/deps?ecosystem=' + depsExample(meta, dmeta, origin).ecosystem + '&pkg=' + encodeURIComponent(depsExample(meta, dmeta, origin).pkg),
        note: 'Ranges come from package advisories (' + (dmeta.source || 'GitHub Advisory Database and PyPI Advisory Database, via OSV') + ') for ' + dmeta.cves + ' listed CVEs in ' + dmeta.packages + ' packages. ' +
          'Returns 200 without charge ("charged": false) when none of the dependencies has a listed advisory. Otherwise the request is charged, even if no installed version turns out to be affected. ' +
          'Unreadable files return 400 without charge. Files are not stored. An empty "affected" list does not mean the project has no vulnerabilities.',
      }] : []),
      {
        method: 'GET', path: '/api/v1/check', paid: true,
        summary: 'Is this version affected? Matches name@version pairs against NVD affected-version ranges.',
        query: { pkg: 'comma-separated name@version pairs, up to ' + MAX_PKGS + '. name is a product name in CPE style (nginx, log4j, http_server) or vendor:product (apache:http_server).' },
        example: origin + '/api/v1/check?pkg=' + encodeURIComponent(c.pkg),
        note: 'status is affected, not_affected, undetermined (no usable version range yet) or unknown_product. If no name matches any product, the response is 404 without charge. "not_affected" only means no listed CVE matched; see items_with_version_ranges for coverage.',
      },
      {
        method: 'GET', path: '/api/v1/changes', paid: true,
        summary: 'What changed since a given time (new CVEs, newly exploited, score changes).',
        query: { since: 'ISO 8601 time (default: 24 hours ago)', only: '"kev" for exploited items only', limit: '1-' + MAX_CHANGES + ' (default 25)', offset: 'for paging' },
        example: origin + '/api/v1/changes?since=2026-12-01T00:00:00Z',
        note: 'Returns 200 without charge when nothing changed.',
      },
      {
        method: 'GET', path: '/api/v1/search', paid: true,
        query: {
          q: 'comma-separated names (product, vendor, library, CVE id); matches any. Omit to list the newest.',
          min: 'minimum CVSS score (0-10). Exploited items are always included.',
          only: '"kev" to return only items with confirmed exploitation',
          limit: 'number of items, 1-' + MAX_LIMIT + ' (default 10)',
        },
        example: origin + '/api/v1/search?q=nginx,postgresql&min=9',
      },
      { method: 'GET', path: '/api/v1/cve/{CVE-ID}', paid: true, example: origin + '/api/v1/cve/' + ((meta.example && meta.example.id) || c.id || 'CVE-2026-0001'), note: 'Unknown ids return 404 without charge.' },
    ],
    free: { guide: origin + '/llms.txt', recent: origin + '/api/recent.md', all: origin + '/api/vulns.jsonl', note: 'The free files do not include affected-version ranges.' },
  };
}

const b64url = (bytes) => {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};

// Coinbase（CDP）の facilitator に付ける認証のトークン（JWT、EdDSA、2分間有効）。
// keySecret は CDP が発行する base64 の64バイト（前半32バイトが秘密鍵の種、後半32バイトが公開鍵）。
// uri は「POST api.cdp.coinbase.com/platform/v2/x402/verify」の形で、呼ぶ先ごとに作る。
export async function cdpToken(keyId, keySecret, method, target, now = Math.floor(Date.now() / 1000)) {
  const raw = Uint8Array.from(atob(String(keySecret).trim()), (c) => c.charCodeAt(0));
  if (raw.length !== 64) throw new Error('CDP key secret must be an Ed25519 key');
  const key = await crypto.subtle.importKey('jwk',
    { kty: 'OKP', crv: 'Ed25519', d: b64url(raw.slice(0, 32)), x: b64url(raw.slice(32)) },
    { name: 'Ed25519' }, false, ['sign']);
  const enc = (o) => b64url(new TextEncoder().encode(JSON.stringify(o)));
  const nonce = [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, '0')).join('');
  const head = enc({ alg: 'EdDSA', typ: 'JWT', kid: keyId, nonce });
  const body = enc({ sub: keyId, iss: 'cdp', aud: ['cdp_service'], nbf: now, exp: now + 120, uri: method + ' ' + target.host + target.pathname });
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, key, new TextEncoder().encode(head + '.' + body)));
  return head + '.' + body + '.' + b64url(sig);
}

async function facilitator(meta, env, path, payload, requirements) {
  try {
    const target = new URL(meta.facilitator + path);
    const headers = { 'Content-Type': 'application/json' };
    if (target.host === 'api.cdp.coinbase.com') {  // CDP はAPIキーでの認証が要る（キーは Cloudflare のシークレットに置く）
      if (!env.CDP_API_KEY_ID || !env.CDP_API_KEY_SECRET) return { error: 'facilitator is not configured' };
      headers.Authorization = 'Bearer ' + await cdpToken(env.CDP_API_KEY_ID, env.CDP_API_KEY_SECRET, 'POST', target);
    }
    const res = await fetch(target, {
      method: 'POST',
      headers,
      body: JSON.stringify({ x402Version: 2, paymentPayload: payload, paymentRequirements: requirements }),
      signal: AbortSignal.timeout(25000),
    });
    const body = await res.json().catch(() => null);
    const extRes = res.headers.get('EXTENSION-RESPONSES');  // 一覧（Bazaar）への登録の結果など。買い手には渡さない
    if (extRes) { try { console.log('x402 extensions', path, JSON.stringify(unb64(extRes))); } catch (e) { /* 読めなくても支払いには関係ない */ } }
    if (body && typeof body === 'object' && ('isValid' in body || 'success' in body)) return body;
    // 認証の失敗など、検証・確定の結果ではない応答。原因が分かるよう、相手の説明を短く添える
    const why = body && typeof body === 'object' ? String(body.errorMessage || body.message || body.error || body.errorType || '').slice(0, 200) : '';
    return { error: 'facilitator returned ' + res.status + (why ? ': ' + why : '') };
  } catch (e) {
    return { error: 'facilitator is unreachable' };
  }
}

// 支払いが確定した呼び出しの記録（どの道筋が、何を指定して呼ばれたか）。需要を知るためのもので、
// 残すのは日時、道筋、指定、支払ったウォレットのアドレス、取引の番号、クライアントの名乗り（User-Agent）だけ。
// IPアドレスは残さない。ここを変えるときは、プライバシーポリシー（build.privacy_page()）も直す。
const LOG_TTL = 365 * 86400;  // 1年で自動的に消える
const LOG_PARAMS = ['pkg', 'ecosystem', 'q', 'min', 'only', 'limit', 'since', 'offset'];

// extra は、URL に出ない指定のうち残すもの（依存ファイルの照合では、ファイルの種類と調べた数だけ。ファイルの中身は残さない）
export function callRecord(now, route, cveId, params, settled, userAgent, count, extra) {
  const query = {};
  for (const k of LOG_PARAMS) if (params.has(k)) query[k] = String(params.get(k)).slice(0, 400);
  Object.assign(query, extra || {});
  const tx = String(settled.transaction || '');
  return {
    key: 'pay:' + now.toISOString() + ':' + (tx.replace(/^0x/, '').slice(0, 8) || 'notx'),
    value: {
      t: now.toISOString(), route, ...(cveId ? { id: cveId } : {}), query,
      payer: settled.payer || null, tx: tx || null, network: settled.network || null,
      ua: String(userAgent || '').slice(0, 200), count,
    },
  };
}

export async function onRequest({ request, env }) {
  const url = new URL(request.url);
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
  const path = url.pathname.replace(/^\/api\/v1\/?/, '').replace(/\/+$/, '');
  // POST を受けるのは、依存ファイルの照合だけ
  if (request.method !== 'GET' && !(request.method === 'POST' && path === 'deps')) return json(405, { error: 'method not allowed' }, { Allow: path === 'deps' ? 'GET, POST, OPTIONS' : 'GET, OPTIONS' });

  const read = async (name) => {
    const res = await env.ASSETS.fetch(new URL('/api/v1/' + name, url));
    return res.ok ? res.text() : null;
  };
  let meta = null;
  try { meta = JSON.parse(await read('meta.json')); } catch (e) { meta = null; }
  if (!meta || !meta.requirements) return json(404, { error: 'this API is not available' });

  let dmeta = null;  // 依存ファイルの照合の索引の説明。無ければ、その道筋は出していない（config.json の deps.enabled）
  if (path === '' || path === 'deps') { try { dmeta = JSON.parse(await read('deps.json')); } catch (e) { dmeta = null; } }
  if (path === '') return json(200, describe(meta, url.origin, dmeta), { 'Cache-Control': 'public, max-age=900' });

  // 何を返すかを先に決める（誤った要求や、無い番号・無い製品には、支払いを求めずに答える）
  const cve = /^cve\/(CVE-\d{4}-\d{4,})$/i.exec(path);
  const route = cve ? 'cve' : PATHS[path] ? path : null;
  if (!route) return json(404, { error: 'not found', see: url.origin + '/api/v1' });
  const sig = request.headers.get('PAYMENT-SIGNATURE');
  const p = url.searchParams;
  const unavailable = () => json(503, { error: 'data is unavailable' }, { 'Retry-After': '600' });

  let build;         // 支払いの検証のあとで呼び、返す本体を作る。作れなければ null
  let logExtra = null;
  let advertise = false;  // 指定が足りない要求にも、支払いの無いあいだは 402 で条件を見せる（一覧の検査が何も付けずに呼ぶため）
  if (route === 'check') {
    if (!p.get('pkg')) {
      if (sig) return json(400, { error: 'pkg is required, e.g. pkg=nginx@1.24.0,openssl@3.0.1' });
      advertise = true;
    } else {
      const pkgs = parsePkgs(p.get('pkg'));
      if (!pkgs) return json(400, { error: 'pkg must be comma-separated name@version pairs (up to ' + MAX_PKGS + '), e.g. pkg=nginx@1.24.0,openssl@3.0.1' });
      const text = await read('affected.txt');
      if (text === null) return unavailable();
      const results = pkgs.map((k) => check(text, k));
      if (results.every((r) => r.status === 'unknown_product')) {
        return json(404, { error: 'no product with these names is listed. Names follow CPE product ids (e.g. nginx, log4j, http_server). Try /api/v1/search to find the id.', packages: pkgs.map((k) => k.package) });
      }
      build = async () => {
        // 記録の本体を付けるのは、危ない順に MAX_LIMIT 件まで。残りは番号とURLだけ
        const top = results.flatMap((r) => r.affected).sort((a, b) => (b.kev - a.kev) || (b.score - a.score)).slice(0, MAX_LIMIT);
        const recs = new Map((await records(read, top.map((x) => [x.id, x.shard]))).map((r) => [r.id, r]));
        return {
          generated: meta.generated,
          coverage: { items: meta.count, items_with_version_ranges: meta.with_ranges, note: 'Only CVEs with CVSS 7.0+ or confirmed exploitation are listed. "not_affected" means no listed CVE matched this version.' },
          results: results.map((r) => ({
            ...r,
            affected: r.affected.map((x) => ({
              ...(recs.get(x.id) || { id: x.id, url: url.origin + '/v/' + x.id, exploited: x.kev }),
              matched: { vendor: x.vendor, product: x.product, range: rangeText(x.range) },
              fixed_in: x.range.ee !== undefined ? x.range.ee : null,
            })),
          })),
        };
      };
    }
  } else if (route === 'deps') {
    if (!dmeta) return json(404, { error: 'not found', see: url.origin + '/api/v1' });
    const how = 'POST the dependency file as the body with ?file=<name> (' + DEPS_FILES + '), or send JSON {"ecosystem":"npm","packages":["name@version"]}, or GET ?ecosystem=npm&pkg=name@version,...';
    let input = null;
    if (request.method === 'POST') {
      const tooLarge = () => json(413, { error: 'the file is too large (limit ' + MAX_BODY + ' bytes). Send the name@version pairs as JSON instead.' });
      if (Number(request.headers.get('Content-Length') || 0) > MAX_BODY) return tooLarge();
      const text = await request.text();
      if (text.length > MAX_BODY) return tooLarge();
      if (text.trim()) {
        input = { filename: p.get('file') || '', content: text };
        if (!input.filename && (request.headers.get('Content-Type') || '').includes('application/json')) {
          try {
            const j = JSON.parse(text);
            if (j && Array.isArray(j.packages) && j.ecosystem) input = { ecosystem: j.ecosystem, packages: j.packages };
            else if (j && typeof j.content === 'string' && typeof j.filename === 'string') input = { filename: j.filename, content: j.content };
          } catch (e) { /* 依存ファイルとして読む */ }
        }
      }
    } else if (p.get('pkg')) {
      input = { ecosystem: p.get('ecosystem'), packages: p.get('pkg').split(',').map((x) => x.trim()).filter(Boolean) };
    }
    if (!input) {
      if (sig) return json(400, { error: 'nothing to check. ' + how });
      advertise = true;
    } else {
      const out = await runDeps(read, url.origin, input);
      if (out.error) return json(out.unavailable ? 503 : 400, out.unavailable ? out : { ...out, usage: how }, out.unavailable ? { 'Retry-After': '600' } : undefined);
      // どの依存の名前も掲載中の件に出てこなければ、無料で答える（版が当たるかどうかは、支払いの前には教えない）
      if (!out.summary.listed_packages) return json(200, { ...out, charged: false });
      logExtra = { file: out.file, ecosystem: out.ecosystem, checked: out.checked };
      build = async () => out;
    }
  } else {
    const index = await read('index.txt');
    if (index === null) return unavailable();
    const onlyKev = p.get('only') === 'kev';
    if (p.has('only') && !onlyKev) return json(400, { error: 'only must be "kev"' });
    if (route === 'cve') {
      const hit = locate(index, cve[1].toUpperCase());
      if (!hit) return json(404, { error: 'no such item. Only CVSS 7.0+ or exploited vulnerabilities are listed.' });
      build = async () => (await records(read, [hit]))[0] || null;
    } else if (route === 'changes') {
      const t = p.get('since') ? new Date(p.get('since')) : new Date(Date.now() - 86400000);
      const limit = p.has('limit') ? parseInt(p.get('limit'), 10) : 25;
      const offset = p.has('offset') ? parseInt(p.get('offset'), 10) : 0;
      if (isNaN(t)) return json(400, { error: 'since must be an ISO 8601 time, e.g. 2026-12-01T00:00:00Z' });
      if (!(limit >= 1 && limit <= MAX_CHANGES)) return json(400, { error: 'limit must be 1-' + MAX_CHANGES });
      if (!(offset >= 0)) return json(400, { error: 'offset must be 0 or more' });
      if (!p.get('since') && !sig) advertise = true;  // 何も付けない要求には、変化の有無によらず条件を見せる
      const since = t.toISOString().slice(0, 19) + 'Z';
      const c = changes(index, since, onlyKev, offset, limit);
      const head = { generated: meta.generated, since, total: c.total, offset };
      if (!c.picks.length) return json(200, { ...head, count: 0, more: false, items: [], charged: false });  // 変化が無ければ無料
      build = async () => {
        const items = await records(read, c.picks);
        return { ...head, count: items.length, more: offset + c.picks.length < c.total, items };
      };
    } else {
      const words = parseWords(p.get('q'));
      const min = p.has('min') ? parseFloat(p.get('min')) : 0;
      const limit = p.has('limit') ? parseInt(p.get('limit'), 10) : 10;
      if (p.get('q') && !words.length) return json(400, { error: 'q: each name must be 2-60 characters' });
      if (!(min >= 0 && min <= 10)) return json(400, { error: 'min must be 0-10' });
      if (!(limit >= 1 && limit <= MAX_LIMIT)) return json(400, { error: 'limit must be 1-' + MAX_LIMIT });
      const picks = search(index, words, min, onlyKev, limit);
      build = async () => {
        const items = await records(read, picks);
        return { generated: meta.generated, query: { q: words, min, only: p.get('only') || null, limit }, count: items.length, items };
      };
    }
  }

  // 支払い
  const requirements = meta.requirements;
  const required = (error, extra) => {
    const body = {
      x402Version: 2, error,
      // url には問い合わせの部分（?q=…）を入れない（一覧では、道筋ごとに1つの資源として扱われる）
      resource: {
        url: url.origin + (cve ? '/api/v1/cve/' + cve[1].toUpperCase() : PATHS[route]),
        description: ABOUT[route], mimeType: 'application/json',
        ...SERVICE, iconUrl: url.origin + '/static/icon-192.png',
      },
      accepts: [requirements],
      extensions: { bazaar: bazaar(meta, route, cve ? cve[1].toUpperCase() : null, url.origin, dmeta) },
    };
    return json(402, body, { 'PAYMENT-REQUIRED': b64(body), ...extra });
  };
  if (!sig || advertise) {
    return required(request.headers.get('X-PAYMENT') ? 'x402 v1 (X-PAYMENT) is not supported. Use x402 v2 (PAYMENT-SIGNATURE).' : 'PAYMENT-SIGNATURE header is required');
  }
  let payload;
  try { payload = unb64(sig); } catch (e) { payload = null; }
  if (!payload || typeof payload !== 'object' || !payload.payload || !payload.accepted) return json(400, { error: 'malformed PAYMENT-SIGNATURE' });
  const a = payload.accepted;
  const same = payload.x402Version === 2 && a.scheme === requirements.scheme && a.network === requirements.network &&
    String(a.amount) === requirements.amount && String(a.asset).toLowerCase() === requirements.asset.toLowerCase() &&
    String(a.payTo).toLowerCase() === requirements.payTo.toLowerCase();
  if (!same) return required('payment does not match the current requirements');

  const v = await facilitator(meta, env, '/verify', payload, requirements);
  if (v.error) return json(v.error.includes('not configured') ? 503 : 500, { error: v.error });
  if (!v.isValid) return required(v.invalidReason || 'payment verification failed');

  const body = await build();
  if (!body) return unavailable();  // 確定の前なので課金されない

  const s = await facilitator(meta, env, '/settle', payload, requirements);
  if (s.error) return json(500, { error: s.error });
  if (!s.success) return required(s.errorReason || 'payment settlement failed', { 'PAYMENT-RESPONSE': b64(s) });

  if (meta.log && env.PAID_LOG) {
    // 記録に失敗しても、支払い済みの応答は必ず返す
    try {
      const n = Array.isArray(body.items) ? body.items.length : Array.isArray(body.results) ? body.results.length : Array.isArray(body.affected) ? body.affected.length : 1;
      const rec = callRecord(new Date(), route, cve ? cve[1].toUpperCase() : null, p, s, request.headers.get('User-Agent'), n, logExtra);
      await env.PAID_LOG.put(rec.key, JSON.stringify(rec.value), { expirationTtl: LOG_TTL });
    } catch (e) { console.log('x402 log failed', String(e)); }
  }
  return json(200, body, { 'PAYMENT-RESPONSE': b64(s) });
}
