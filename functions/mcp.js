// MCP サーバー（Cloudflare Pages Functions）。AIの道具（Claude、Cursor など）が、このサイトのデータを直接調べるための窓口。
//
//   POST /mcp   MCP の Streamable HTTP（JSON-RPC 2.0）。応答は毎回 JSON で返し、接続を保たない（状態を持たない）
//
// 道具（どちらも無料、読むだけ）:
//   search_vulnerabilities  名前のどれかに関係しそうな件。名前を省くと新しい順
//   get_vulnerability       1件の記録
//
// データは有料API（functions/api/v1/[[path]].js）と同じ索引（pipeline/paidapi.py が作る api/v1/）を読む。
// そのため、config.json の x402.enabled を false にすると、ここも「データがありません」と答える。
// 影響するバージョンの範囲（affected）は有料だけの価値なので、ここでは必ず外して返す。
// 無料枠は1回の処理時間が短いので、索引は文字列の検索だけで照合する（有料APIの search / locate をそのまま使う）。

import { parseWords } from './feed.js';
import { search, locate, records } from './api/v1/[[path]].js';

const VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];  // 対応する MCP の版（新しい順）
const MAX_LIMIT = 25;
const MAX_BODY = 65536;
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Accept, Authorization, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID',
};

const SCOPE = 'Covers CVEs with CVSS 7.0+ or confirmed exploitation (CISA KEV), from NVD, CISA KEV, JVN iPedia and EPSS; updated hourly.';

function tools() {
  const readOnly = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
  return [
    {
      name: 'search_vulnerabilities',
      title: 'Search vulnerabilities',
      description: 'Search high-severity and actively exploited vulnerabilities by product, vendor or library name. ' +
        'Returns CVE records (newest first) with CVSS, EPSS, CISA KEV status, affected product names, the official English description and a Japanese summary. ' +
        'Omit query to list the newest items. Names match as substrings, so check the description to confirm each hit is the same product. ' + SCOPE +
        ' No hit does not mean no vulnerability.',
      inputSchema: {
        type: 'object',
        properties: {
          query: { type: 'string', description: 'Comma-separated names (product, vendor, library or CVE id), e.g. "nginx,postgresql". Matches any. Each name 2-60 characters, up to 20 names.' },
          min_cvss: { type: 'number', minimum: 0, maximum: 10, description: 'Minimum CVSS score. Exploited items are always included.' },
          exploited_only: { type: 'boolean', description: 'Return only items with confirmed exploitation (CISA KEV).' },
          limit: { type: 'integer', minimum: 1, maximum: MAX_LIMIT, description: 'Number of items (default 10).' },
        },
        additionalProperties: false,
      },
      annotations: { title: 'Search vulnerabilities', ...readOnly },
    },
    {
      name: 'get_vulnerability',
      title: 'Get one vulnerability',
      description: 'Look up one vulnerability by CVE id. Returns the CVSS score and vector, EPSS, CISA KEV status, affected product names, ' +
        'update history, the official English description, a Japanese summary and links to primary sources. ' + SCOPE +
        ' Ids outside this coverage are reported as not listed.',
      inputSchema: {
        type: 'object',
        properties: { cve_id: { type: 'string', pattern: '^CVE-[0-9]{4}-[0-9]{4,}$', description: 'CVE id, e.g. CVE-2026-0001.' } },
        required: ['cve_id'],
        additionalProperties: false,
      },
      annotations: { title: 'Get one vulnerability', ...readOnly },
    },
  ];
}

function instructions(origin) {
  return 'Zeijaku Vulnerability Watch (' + origin + '). ' + SCOPE + ' ' +
    'Use search_vulnerabilities with the names of the software in use, then confirm each hit against description_en (affected versions are usually stated there). ' +
    'Report exploited items first, then by CVSS score, and link both the article (url) and the primary sources (sources). ' +
    'Do not state "affected" or "not affected" by guesswork; say it needs checking when the description is not conclusive. ' +
    'Japanese summaries are machine-generated. ' +
    'Machine-readable affected-version ranges and version checks (name@version) are not included here; they are offered by the paid HTTP API (x402): ' + origin + '/api/v1';
}

// 道具の結果。本体は JSON の文にして返す。
const result = (obj) => ({ content: [{ type: 'text', text: JSON.stringify(obj) }], isError: false });
// 入力の誤りなど。AIが読んで直せるよう、エラーではなく「失敗した結果」として返す。
const failed = (text) => ({ content: [{ type: 'text', text }], isError: true });

// 有料だけの項目を外す
function free(rec) {
  const { affected, affected_truncated, ...rest } = rec;
  return rest;
}

// 道具を実行する。read は api/v1/ のファイルを読む関数（無ければ null を返す）。知らない道具なら null。
export async function callTool(name, args, read, origin) {
  if (name !== 'search_vulnerabilities' && name !== 'get_vulnerability') return null;
  const a = args && typeof args === 'object' && !Array.isArray(args) ? args : {};
  const paid = 'Affected-version ranges and version checks are available from the paid API (x402): ' + origin + '/api/v1';

  if (name === 'get_vulnerability') {
    const id = String(a.cve_id || '').trim().toUpperCase();
    if (!/^CVE-\d{4}-\d{4,}$/.test(id)) return failed('cve_id must look like CVE-2026-0001');
    const index = await read('index.txt');
    if (index === null) return failed('Data is temporarily unavailable. Try again later.');
    const hit = locate(index, id);
    const rec = hit ? (await records(read, [hit]))[0] : null;
    if (!rec) return result({ id, listed: false, note: 'Not listed. Only vulnerabilities with CVSS 7.0+ or confirmed exploitation are listed. See https://nvd.nist.gov/vuln/detail/' + id });
    return result({ listed: true, item: free(rec), note: paid });
  }

  if (a.query !== undefined && typeof a.query !== 'string') return failed('query must be a string of comma-separated names');
  const words = parseWords(a.query);
  if (a.query && a.query.trim() && !words.length) return failed('query: each name must be 2-60 characters');
  const min = a.min_cvss === undefined || a.min_cvss === null ? 0 : Number(a.min_cvss);
  const limit = a.limit === undefined || a.limit === null ? 10 : Number(a.limit);
  if (!(min >= 0 && min <= 10)) return failed('min_cvss must be 0-10');
  if (!(Number.isInteger(limit) && limit >= 1 && limit <= MAX_LIMIT)) return failed('limit must be an integer, 1-' + MAX_LIMIT);
  const onlyKev = a.exploited_only === true;
  const index = await read('index.txt');
  if (index === null) return failed('Data is temporarily unavailable. Try again later.');
  const items = (await records(read, search(index, words, min, onlyKev, limit))).map(free);
  return result({
    query: { names: words, min_cvss: min, exploited_only: onlyKev, limit },
    count: items.length, items,
    note: 'Matched by name as substrings; confirm each hit against description_en. No hit does not mean no vulnerability. ' + paid,
  });
}

// JSON-RPC の1通を処理する。返り値は応答（通知など、応答が要らないものは null）。
export async function handle(msg, read, origin) {
  const ok = msg && typeof msg === 'object' && !Array.isArray(msg) && msg.jsonrpc === '2.0';
  const id = ok && (typeof msg.id === 'string' || typeof msg.id === 'number') ? msg.id : null;
  const error = (code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });
  if (!ok || (typeof msg.method !== 'string' && id === null)) return error(-32600, 'Invalid Request');
  if (typeof msg.method !== 'string') return null;  // こちらからは何も頼まないので、相手からの応答は読み捨てる
  if (id === null) return null;                     // 通知（notifications/initialized など）
  const reply = (res) => ({ jsonrpc: '2.0', id, result: res });
  const params = msg.params && typeof msg.params === 'object' ? msg.params : {};

  if (msg.method === 'initialize') {
    return reply({
      protocolVersion: VERSIONS.includes(params.protocolVersion) ? params.protocolVersion : VERSIONS[0],
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: 'zeijaku-vulnerability-watch', title: 'Zeijaku Vulnerability Watch', version: '1.0.0' },
      instructions: instructions(origin),
    });
  }
  if (msg.method === 'ping') return reply({});
  if (msg.method === 'tools/list') return reply({ tools: tools() });
  if (msg.method === 'tools/call') {
    if (typeof params.name !== 'string') return error(-32602, 'Invalid params: name is required');
    const res = await callTool(params.name, params.arguments, read, origin);
    return res ? reply(res) : error(-32602, 'Unknown tool: ' + params.name);
  }
  return error(-32601, 'Method not found: ' + msg.method);
}

function json(status, body, headers) {
  return new Response(body === null ? null : JSON.stringify(body), {
    status,
    headers: { ...(body === null ? {} : { 'Content-Type': 'application/json; charset=utf-8' }), 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex', ...CORS, ...headers },
  });
}

export async function onRequest({ request, env }) {
  const url = new URL(request.url);
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
  if (request.method !== 'POST') {
    // こちらから送り出す通知は無いので、GET（SSE の待ち受け）は受けない。DELETE（接続の終了）も、状態を持たないので受けない
    return json(405, { error: 'This is an MCP server (Streamable HTTP). Send JSON-RPC by POST.', docs: url.origin + '/ai' }, { Allow: 'POST, OPTIONS' });
  }
  const rpcError = (status, code, message) => json(status, { jsonrpc: '2.0', id: null, error: { code, message } });
  const text = await request.text();
  if (text.length > MAX_BODY) return rpcError(413, -32600, 'Request is too large');
  let body;
  try { body = JSON.parse(text); } catch (e) { return rpcError(400, -32700, 'Parse error'); }

  const files = new Map();  // 同じ要求の中では、同じファイルを1回だけ読む
  const read = (name) => {
    if (!files.has(name)) {
      files.set(name, env.ASSETS.fetch(new URL('/api/v1/' + name, url)).then((res) => (res.ok ? res.text() : null), () => null));
    }
    return files.get(name);
  };

  if (Array.isArray(body)) {  // まとめて送る形（古い版の MCP）
    if (!body.length || body.length > 20) return rpcError(400, -32600, 'Invalid Request');
    const out = [];
    for (const m of body) {
      const r = await handle(m, read, url.origin);
      if (r) out.push(r);
    }
    return out.length ? json(200, out) : json(202, null);
  }
  const res = await handle(body, read, url.origin);
  return res ? json(200, res) : json(202, null);
}
