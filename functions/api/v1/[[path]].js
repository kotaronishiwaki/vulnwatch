// AIエージェント向けの有料API（Cloudflare Pages Functions）。支払いは x402 v2（HTTP 402）。
//
//   GET /api/v1                      案内（無料）。使い方、料金、支払いの条件
//   GET /api/v1/search?q=nginx,redis 名前のどれかに関係しそうな件（有料）。q を省くと新しい順
//         &min=9                     CVSS 9.0 以上だけ（悪用確認済みはスコアにかかわらず入れる）
//         &only=kev                  悪用確認済みだけ
//         &limit=10                  返す件数（1〜25、既定 10）
//   GET /api/v1/cve/CVE-2026-0001    1件の記録（有料）
//
// 支払いの流れ（x402 v2）:
//   1. PAYMENT-SIGNATURE ヘッダーの無い要求には 402 と PAYMENT-REQUIRED ヘッダー（条件のJSONをbase64にしたもの）を返す
//   2. 相手は条件に合わせて署名し、PAYMENT-SIGNATURE を付けて同じURLを取り直す
//   3. facilitator の /verify で署名を確かめ、/settle で送金を確定させてから、データと PAYMENT-RESPONSE を返す
// 署名の検証もチェーンへの送信も facilitator が行う。こちらは秘密鍵を持たず、何も保存しない。
//
// データは、サイト生成のときに作る api/v1/meta.json, index.txt, d/番号.jsonl（pipeline/paidapi.py）。
// /api/v1/ 以下はこの関数が先に受けるので、それらのファイルは外から直接は取れない。
// 無料枠は1回の処理時間が短いので、索引は文字列の検索だけで照合し、JSONに直すのは返す件だけにする。

import { parseWords } from '../../feed.js';

const MAX_LIMIT = 25;
const ALNUM = /[a-z0-9]/;
const CORS = {
  'Access-Control-Allow-Origin': '*',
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
// 行の形: CVE番号 \t 分割ファイルの番号 \t スコア \t 悪用確認(0/1) \t 照合用の文（小文字）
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
async function records(read, picks) {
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

// x402 の一覧（Bazaar）に載せるための説明。402 の応答に付け、相手が支払いに写して facilitator へ届ける。
// info は呼び方と応答の見本、schema は info の形（JSON Schema）。
const SERVICE = { serviceName: 'Zeijaku Vulnerability Watch', tags: ['security', 'vulnerability', 'cve', 'kev', 'cvss'] };
const ABOUT = {
  search: 'Search high-severity (CVSS 7.0+) and actively exploited (CISA KEV) vulnerabilities by product, vendor or library name. ' +
    'Returns CVE records with CVSS, EPSS, KEV status, affected products, the official English description and a Japanese summary. ' +
    'Data comes from NVD, CISA KEV, JVN iPedia and EPSS and is updated hourly.',
  cve: 'Look up one vulnerability by CVE id. Returns the CVSS score and vector, EPSS, CISA KEV status, affected products, ' +
    'update history, the official English description and a Japanese summary. Covers CVEs with CVSS 7.0+ or confirmed exploitation; ' +
    'unknown ids return 404 without charge.',
};

export function bazaar(meta, cveId) {
  const ex = meta.example || null;
  const str = { type: 'string' };
  const input = { type: 'http', method: 'GET' };
  const props = { type: { type: 'string', const: 'http' }, method: { type: 'string', enum: ['GET'] } };
  let out;
  if (cveId) {
    input.pathParams = { id: cveId };
    props.pathParams = { type: 'object', properties: { id: { type: 'string', description: 'CVE id, e.g. CVE-2026-0001' } }, required: ['id'] };
    out = ex;
  } else {
    input.queryParams = { q: 'nginx,postgresql', min: '9', limit: '5' };
    props.queryParams = {
      type: 'object',
      properties: {
        q: { ...str, description: 'Comma-separated names (product, vendor, library or CVE id); matches any. Omit to list the newest.' },
        min: { ...str, description: 'Minimum CVSS score, 0-10. Exploited items are always included.' },
        only: { ...str, enum: ['kev'], description: 'Return only items with confirmed exploitation.' },
        limit: { ...str, description: 'Number of items, 1-' + MAX_LIMIT + ' (default 10).' },
      },
    };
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
  if (cveId) ext.routeTemplate = '/api/v1/cve/:id';
  return ext;
}

function describe(meta, origin) {
  const r = meta.requirements;
  return {
    name: meta.site + ' API',
    description: 'Vulnerabilities (CVE) with CVSS 7.0+ or confirmed exploitation (CISA KEV), with Japanese summaries. Sources: NVD, CISA KEV, JVN iPedia, EPSS. Updated hourly.',
    generated: meta.generated,
    items: meta.count,
    payment: {
      protocol: 'x402', x402Version: 2, price: meta.price + ' ' + meta.currency + ' per request', chain: meta.chain,
      scheme: r.scheme, network: r.network, asset: r.asset, amount: r.amount, payTo: r.payTo,
      note: 'Request without PAYMENT-SIGNATURE returns 402 with the PAYMENT-REQUIRED header. You are charged only for 200 responses.',
    },
    endpoints: [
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
      { method: 'GET', path: '/api/v1/cve/{CVE-ID}', paid: true, example: origin + '/api/v1/cve/CVE-2026-0001', note: 'Unknown ids return 404 without charge.' },
    ],
    free: { guide: origin + '/llms.txt', recent: origin + '/api/recent.md', all: origin + '/api/vulns.jsonl' },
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

export async function onRequest({ request, env }) {
  const url = new URL(request.url);
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
  if (request.method !== 'GET') return json(405, { error: 'method not allowed' }, { Allow: 'GET, OPTIONS' });

  const read = async (name) => {
    const res = await env.ASSETS.fetch(new URL('/api/v1/' + name, url));
    return res.ok ? res.text() : null;
  };
  let meta = null;
  try { meta = JSON.parse(await read('meta.json')); } catch (e) { meta = null; }
  if (!meta || !meta.requirements) return json(404, { error: 'this API is not available' });

  const path = url.pathname.replace(/^\/api\/v1\/?/, '').replace(/\/+$/, '');
  if (path === '') return json(200, describe(meta, url.origin), { 'Cache-Control': 'public, max-age=900' });

  // 何を返すかを先に決める（誤った要求や、無い番号には、支払いを求めずに答える）
  const cve = /^cve\/(CVE-\d{4}-\d{4,})$/i.exec(path);
  if (path !== 'search' && !cve) return json(404, { error: 'not found', see: url.origin + '/api/v1' });
  const index = await read('index.txt');
  if (index === null) return json(503, { error: 'data is unavailable' }, { 'Retry-After': '600' });

  let picks;
  let query = null;
  if (cve) {
    const hit = locate(index, cve[1].toUpperCase());
    if (!hit) return json(404, { error: 'no such item. Only CVSS 7.0+ or exploited vulnerabilities are listed.' });
    picks = [hit];
  } else {
    const p = url.searchParams;
    const words = parseWords(p.get('q'));
    const min = p.has('min') ? parseFloat(p.get('min')) : 0;
    const limit = p.has('limit') ? parseInt(p.get('limit'), 10) : 10;
    if (p.get('q') && !words.length) return json(400, { error: 'q: each name must be 2-60 characters' });
    if (!(min >= 0 && min <= 10)) return json(400, { error: 'min must be 0-10' });
    if (!(limit >= 1 && limit <= MAX_LIMIT)) return json(400, { error: 'limit must be 1-' + MAX_LIMIT });
    if (p.has('only') && p.get('only') !== 'kev') return json(400, { error: 'only must be "kev"' });
    query = { q: words, min, only: p.get('only') || null, limit };
    picks = search(index, words, min, p.get('only') === 'kev', limit);
  }

  // 支払い
  const requirements = meta.requirements;
  const required = (error, extra) => {
    const body = {
      x402Version: 2, error,
      // url には問い合わせの部分（?q=…）を入れない（一覧では、道筋ごとに1つの資源として扱われる）
      resource: {
        url: url.origin + (cve ? '/api/v1/cve/' + cve[1].toUpperCase() : '/api/v1/search'),
        description: cve ? ABOUT.cve : ABOUT.search, mimeType: 'application/json',
        ...SERVICE, iconUrl: url.origin + '/static/icon-192.png',
      },
      accepts: [requirements],
      extensions: { bazaar: bazaar(meta, cve ? cve[1].toUpperCase() : null) },
    };
    return json(402, body, { 'PAYMENT-REQUIRED': b64(body), ...extra });
  };
  const sig = request.headers.get('PAYMENT-SIGNATURE');
  if (!sig) {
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

  const items = await records(read, picks);
  if (cve && !items.length) return json(503, { error: 'data is unavailable' }, { 'Retry-After': '600' });  // 確定の前なので課金されない

  const s = await facilitator(meta, env, '/settle', payload, requirements);
  if (s.error) return json(500, { error: s.error });
  if (!s.success) return required(s.errorReason || 'payment settlement failed', { 'PAYMENT-RESPONSE': b64(s) });

  const body = cve ? items[0] : { generated: meta.generated, query, count: items.length, items };
  return json(200, body, { 'PAYMENT-RESPONSE': b64(s) });
}
