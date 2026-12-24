// 依存ファイルの照合。有料API（functions/api/v1/[[path]].js の /api/v1/deps）が使う部品で、ここ自体は窓口を持たない
// （onRequest を書き出さないので、/api/deps という道筋はできない）。
//
// 読める依存ファイル: package-lock.json / npm-shrinkwrap.json、pnpm-lock.yaml、yarn.lock（v1 と Berry）、
//   requirements.txt（== で固定した行だけ）、Pipfile.lock、poetry.lock、uv.lock、composer.lock
//
// 照合に使うのは pipeline/osv.py が作る api/v1/pkgs.txt（OSV の GitHub Advisory Database と PyPI Advisory Database の範囲のうち、
// このサイトに掲載中の CVE、つまり CVSS 7.0以上か悪用確認済みの件だけ）。全部の脆弱性を見る道具ではない。
// 範囲から判断できない件は needs_review に分けて返す。推測で「影響あり・なし」を決めない。
// 受け取った依存ファイルは、保存も記録もしない。
// 無料枠は1回の処理時間が短いので、索引は1回だけ読んで Map にし、依存の数だけ引く。

import { vcmp, inRange, rangeText } from './v1/[[path]].js';

export const MAX_BODY = 5 * 1024 * 1024;  // 受ける依存ファイルの大きさ
export const MAX_DEPS = 20000;            // 1回で調べる「名前@版」の数（重複を除いたあと）
const MAX_SKIPPED = 50;                   // 結果に載せる「調べなかったもの」の数
const ECOS = { npm: 'npm', pypi: 'PyPI', packagist: 'Packagist', composer: 'Packagist', pip: 'PyPI', python: 'PyPI' };

export function normEco(e) {
  return ECOS[String(e || '').trim().toLowerCase()] || null;
}

export function normName(eco, name) {
  const n = String(name || '').trim().toLowerCase();
  return eco === 'PyPI' ? n.replace(/[-_.]+/g, '-') : n;
}

const isVersion = (v) => typeof v === 'string' && /^v?\d/.test(v.trim()) && v.length <= 80 && !/[\s\t]/.test(v.trim());

// ---------- 依存ファイルの読み取り ----------
// どれも返り値は { kind, ecosystem, deps: [{name, version, dev?}], skipped: [{name, spec, reason}] }

function lastAt(s) {  // 「名前@版」の区切りの @（スコープの @ は除く）
  return s.lastIndexOf('@') > 0 ? s.lastIndexOf('@') : -1;
}

export function parsePackageLock(text) {
  const j = JSON.parse(text);
  const deps = [];
  const skipped = [];
  if (j && j.packages && typeof j.packages === 'object') {  // lockfileVersion 2 と 3
    for (const [key, p] of Object.entries(j.packages)) {
      if (!key || !p || typeof p !== 'object' || p.link) continue;
      const i = key.lastIndexOf('node_modules/');
      if (i < 0) continue;  // ワークスペース（node_modules の外）は、自分のパッケージなので調べない
      const name = p.name || key.slice(i + 13);  // name があるのは別名で入れたもの（"x": "npm:vite@7.3.6" など）
      if (isVersion(p.version)) deps.push({ name, version: p.version, dev: !!(p.dev || p.devOptional) });
      else skipped.push({ name, spec: String(p.version || p.resolved || ''), reason: 'not a registry version' });
    }
  } else if (j && j.dependencies && typeof j.dependencies === 'object') {  // lockfileVersion 1
    const walk = (obj) => {
      for (const [name, p] of Object.entries(obj)) {
        if (!p || typeof p !== 'object') continue;
        if (isVersion(p.version)) deps.push({ name, version: p.version, dev: !!p.dev });
        else skipped.push({ name, spec: String(p.version || ''), reason: 'not a registry version' });
        if (p.dependencies) walk(p.dependencies);
      }
    };
    walk(j.dependencies);
  } else {
    throw new Error('not a package-lock.json');
  }
  return { kind: 'package-lock.json', ecosystem: 'npm', deps, skipped };
}

export function parsePackageJson(text) {
  const j = JSON.parse(text);
  const deps = [];
  const skipped = [];
  for (const [field, dev] of [['dependencies', false], ['devDependencies', true], ['optionalDependencies', false]]) {
    for (const [name, spec] of Object.entries(j[field] || {})) {
      const s = String(spec).trim();
      if (/^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/.test(s)) deps.push({ name, version: s, dev });
      else skipped.push({ name, spec: s, reason: 'version range, not an installed version. Send the lockfile instead' });
    }
  }
  return { kind: 'package.json', ecosystem: 'npm', deps, skipped };
}

export function parsePnpmLock(text) {
  const lines = text.split(/\r?\n/);
  const ver = /^lockfileVersion:\s*['"]?([\d.]+)/m.exec(text);
  const v5 = ver && parseFloat(ver[1]) < 6;
  const deps = [];
  const skipped = [];
  let inPkgs = false;
  for (const line of lines) {
    if (/^\S/.test(line)) { inPkgs = /^packages:\s*$/.test(line); continue; }
    if (!inPkgs) continue;
    const m = /^ {2}(\S.*):\s*$/.exec(line);
    if (!m) continue;
    let key = m[1].trim().replace(/^['"]|['"]$/g, '').replace(/^\//, '');
    key = key.replace(/\(.*$/, '');  // 相手の版（peer）の注記 (react@18.2.0)
    let name;
    let version;
    if (v5) {
      key = key.replace(/_.*$/, '');
      const i = key.lastIndexOf('/');
      name = key.slice(0, i);
      version = key.slice(i + 1);
    } else {
      const i = lastAt(key);
      if (i < 0) continue;
      name = key.slice(0, i);
      version = key.slice(i + 1);
    }
    if (!name) continue;
    if (isVersion(version)) deps.push({ name, version });
    else skipped.push({ name, spec: version, reason: 'not a registry version' });
  }
  if (!deps.length && !skipped.length && !/^lockfileVersion:/m.test(text)) throw new Error('not a pnpm-lock.yaml');
  return { kind: 'pnpm-lock.yaml', ecosystem: 'npm', deps, skipped };
}

export function parseYarnLock(text) {
  const deps = [];
  const skipped = [];
  let names = null;
  for (const line of text.split(/\r?\n/)) {
    if (!line || line.startsWith('#')) continue;
    if (/^\S/.test(line)) {  // 見出し: "vite@^5.0.0", vite@^5.4.0:  または  "vite@npm:^5.0.0":
      names = null;
      const head = line.replace(/:\s*$/, '');
      if (head.startsWith('__metadata')) continue;
      const first = head.split(/,\s*/)[0].trim().replace(/^"|"$/g, '');
      if (first.indexOf('@workspace:', 1) > 0 || first.indexOf('@file:', 1) > 0 || first.indexOf('@link:', 1) > 0) continue;  // 自分のパッケージ
      let i = first.indexOf('@npm:', 1);
      if (i < 0) i = first.indexOf('@patch:', 1);
      if (i < 0) i = lastAt(first);
      if (i > 0) names = first.slice(0, i);
      continue;
    }
    const m = /^ {2}version:?\s+"?([^"\s]+)"?\s*$/.exec(line);
    if (m && names) {
      if (isVersion(m[1])) deps.push({ name: names, version: m[1] });
      else skipped.push({ name: names, spec: m[1], reason: 'not a registry version' });
      names = null;
    }
  }
  return { kind: 'yarn.lock', ecosystem: 'npm', deps, skipped };
}

export function parseRequirements(text) {
  const deps = [];
  const skipped = [];
  const joined = text.replace(/\\\r?\n/g, ' ');  // 行末の \ で続く行（pip-compile の --hash など）
  for (let line of joined.split(/\r?\n/)) {
    line = line.replace(/(^|\s)#.*$/, '').trim();
    if (!line || line.startsWith('-')) continue;
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$/.exec(line);
    if (!m) continue;
    const spec = m[3].split(';')[0].replace(/\s--hash\S*/g, '').trim();
    const pin = /^===?\s*([^\s,]+)$/.exec(spec);
    if (pin && isVersion(pin[1]) && !pin[1].includes('*')) deps.push({ name: m[1], version: pin[1] });
    else skipped.push({ name: m[1], spec: spec || '(any)', reason: spec.startsWith('@') ? 'not a registry version' : 'not pinned with ==. Send a lockfile or pip freeze output instead' });
  }
  return { kind: 'requirements.txt', ecosystem: 'PyPI', deps, skipped };
}

export function parsePipfileLock(text) {
  const j = JSON.parse(text);
  if (!j || (!j.default && !j.develop)) throw new Error('not a Pipfile.lock');
  const deps = [];
  const skipped = [];
  for (const [sec, dev] of [['default', false], ['develop', true]]) {
    for (const [name, p] of Object.entries(j[sec] || {})) {
      const v = p && typeof p.version === 'string' ? p.version.replace(/^===?/, '') : '';
      if (isVersion(v)) deps.push({ name, version: v, dev });
      else skipped.push({ name, spec: p && (p.git || p.path || p.file) ? String(p.git || p.path || p.file) : '', reason: 'not a registry version' });
    }
  }
  return { kind: 'Pipfile.lock', ecosystem: 'PyPI', deps, skipped };
}

export function parsePoetryLock(text, kind = 'poetry.lock') {
  const deps = [];
  const skipped = [];
  for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const body = block.split(/^\[/m)[0];  // 次の表（[package.dependencies] など）の手前まで
    const name = /^name\s*=\s*"([^"]+)"/m.exec(body);
    const ver = /^version\s*=\s*"([^"]+)"/m.exec(body);
    if (!name) continue;
    const source = /^source\s*=\s*\{([^}]*)\}/m.exec(body);
    if (source && /(git|path|editable|virtual|directory)\s*=/.test(source[1])) continue;  // 自分のパッケージ、git から入れたもの
    const dev = /^category\s*=\s*"dev"/m.test(body);
    if (ver && isVersion(ver[1])) deps.push({ name: name[1], version: ver[1], dev });
    else skipped.push({ name: name[1], spec: ver ? ver[1] : '', reason: 'not a registry version' });
  }
  return { kind, ecosystem: 'PyPI', deps, skipped };
}

export function parseComposerLock(text) {
  const j = JSON.parse(text);
  if (!j || (!Array.isArray(j.packages) && !Array.isArray(j['packages-dev']))) throw new Error('not a composer.lock');
  const deps = [];
  const skipped = [];
  for (const [sec, dev] of [['packages', false], ['packages-dev', true]]) {
    for (const p of j[sec] || []) {
      if (!p || !p.name) continue;
      const v = String(p.version || '');
      if (isVersion(v)) deps.push({ name: p.name, version: v.replace(/^v/, ''), dev });
      else skipped.push({ name: p.name, spec: v, reason: 'development branch, not a released version' });
    }
  }
  return { kind: 'composer.lock', ecosystem: 'Packagist', deps, skipped };
}

const BY_NAME = {
  'package-lock.json': parsePackageLock,
  'npm-shrinkwrap.json': parsePackageLock,
  'package.json': parsePackageJson,
  'pnpm-lock.yaml': parsePnpmLock,
  'yarn.lock': parseYarnLock,
  'pipfile.lock': parsePipfileLock,
  'poetry.lock': (t) => parsePoetryLock(t, 'poetry.lock'),
  'uv.lock': (t) => parsePoetryLock(t, 'uv.lock'),
  'composer.lock': parseComposerLock,
};

// ファイル名（無ければ中身）から種類を決めて読む。読めなければ例外。
export function parseFile(filename, text) {
  const base = String(filename || '').split(/[\\/]/).pop().trim().toLowerCase();
  if (BY_NAME[base]) return BY_NAME[base](text);
  if (/requirements.*\.(txt|in)$|constraints.*\.txt$/.test(base)) return parseRequirements(text);
  const t = text.trimStart();
  if (t.startsWith('{')) {
    const j = JSON.parse(t);
    if (j.lockfileVersion !== undefined) return parsePackageLock(t);
    if (j['content-hash'] !== undefined || Array.isArray(j.packages)) return parseComposerLock(t);
    if (j._meta && (j.default || j.develop)) return parsePipfileLock(t);
    if (j.dependencies || j.devDependencies) return parsePackageJson(t);
    throw new Error('unknown JSON file');
  }
  if (/^lockfileVersion:/m.test(t)) return parsePnpmLock(text);
  if (/^# yarn lockfile v1|^__metadata:/m.test(t)) return parseYarnLock(text);
  if (/^\[\[package\]\]/m.test(t)) return parsePoetryLock(text, /^requires-python|^revision\s*=/m.test(t) ? 'uv.lock' : 'poetry.lock');
  if (/^[A-Za-z0-9][A-Za-z0-9._-]*\s*(\[[^\]]*\])?\s*===?/m.test(t)) return parseRequirements(text);
  throw new Error('unknown file type');
}

// 「名前@版」（npm、Packagist）や「名前==版」（PyPI）の並びを読む。
export function parseList(ecosystem, list) {
  const deps = [];
  const skipped = [];
  for (const raw of list) {
    const s = String(raw || '').trim();
    if (!s) continue;
    let m = /^(.+?)\s*===?\s*(\S+)$/.exec(s);
    let name;
    let version;
    if (m) { name = m[1]; version = m[2]; } else {
      const i = lastAt(s);
      if (i < 0) { skipped.push({ name: s, spec: '', reason: 'no version. Use name@version' }); continue; }
      name = s.slice(0, i);
      version = s.slice(i + 1);
    }
    if (isVersion(version)) deps.push({ name: name.trim(), version: ecosystem === 'Packagist' ? version.trim().replace(/^v/, '') : version.trim() });
    else skipped.push({ name: name.trim(), spec: version, reason: 'not a version' });
  }
  return { kind: 'list', ecosystem, deps, skipped };
}

// ---------- 照合 ----------

// 索引（pkgs.txt）を Map にする。キーは「エコシステム \t 名前」。
// 行の形: エコシステム \t 名前 \t CVE番号 \t スコア \t 悪用確認(0/1) \t EPSS \t 勧告の番号 \t 範囲のJSON \t 題名
export function loadIndex(text) {
  const map = new Map();
  let ls = 0;
  while (ls < text.length) {
    let le = text.indexOf('\n', ls);
    if (le < 0) le = text.length;
    const line = text.slice(ls, le);
    ls = le + 1;
    const a = line.indexOf('\t');
    const b = a < 0 ? -1 : line.indexOf('\t', a + 1);
    if (b < 0) continue;
    const key = line.slice(0, b);
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(line);
  }
  return map;
}

function row(line) {
  const f = line.split('\t');
  let ranges = [];
  try { ranges = JSON.parse(f[7]); } catch (e) { ranges = null; }
  return { cve: f[2], score: parseFloat(f[3]) || null, kev: f[4] === '1', epss: parseFloat(f[5]) || null, advisories: f[6] ? f[6].split(',') : [], ranges, title: f[8] || '' };
}

// 版 v に対する1つの記録の判定。affected / not_affected / undetermined と、当たった範囲。
export function judge(version, ranges) {
  if (!Array.isArray(ranges)) return { status: 'undetermined', reason: 'version ranges could not be read' };
  const partial = ranges.some((r) => r && r.partial);
  let unknown = false;
  for (const r of ranges) {
    if (!r || r.partial) continue;
    const ok = inRange(version, r);
    if (ok === true) return { status: 'affected', range: r };
    if (ok === null) unknown = true;
  }
  if (unknown) return { status: 'undetermined', reason: 'version could not be compared with the advisory ranges' };
  if (partial) return { status: 'undetermined', reason: 'the advisory lists only part of the affected versions' };
  return { status: 'not_affected' };
}

// 当たった範囲から「どの版に上げればよいか」。同じ記録の、今の版より後の修正版のうち一番小さいもの。
export function fixedIn(version, hit, ranges) {
  if (hit && hit.ee) return hit.ee;
  const later = (ranges || []).filter((r) => r && r.ee && vcmp(r.ee, version) === 1).map((r) => r.ee);
  later.sort((a, b) => vcmp(a, b) || 0);
  return later[0] || null;
}

// deps を索引と照合する。origin は記事のURLに使う。
export function checkDeps(index, parsed, origin, meta) {
  const eco = parsed.ecosystem;
  const seen = new Map();  // 名前@版 → 依存（dev は、どこかで本番の依存なら false）
  for (const d of parsed.deps) {
    const name = normName(eco, d.name);
    const key = name + '@' + d.version;
    const prev = seen.get(key);
    if (prev) prev.dev = prev.dev && !!d.dev;
    else seen.set(key, { name: d.name, norm: name, version: d.version, dev: d.dev === undefined ? null : !!d.dev });
  }
  if (seen.size > MAX_DEPS) throw new Error('too many dependencies (' + seen.size + '). The limit is ' + MAX_DEPS);
  const affected = [];
  const review = [];
  let listed = 0;  // 掲載中の件に名前が出てくる依存の数（版が当たるかは別。これが 0 なら、有料APIは料金を取らない）
  for (const d of seen.values()) {
    const lines = index.get(eco + '\t' + d.norm);
    if (!lines) continue;
    listed++;
    for (const line of lines) {
      const r = row(line);
      const j = judge(d.version, r.ranges);
      if (j.status === 'not_affected') continue;
      const base = {
        package: d.name, version: d.version, ...(d.dev === null ? {} : { dev: d.dev }),
        cve: r.cve, cvss: r.score, exploited: r.kev, epss: r.epss, title_ja: r.title,
        url: origin + '/v/' + r.cve, advisories: r.advisories,
      };
      if (j.status === 'affected') {
        affected.push({ ...base, matched_range: rangeText(j.range), fixed_in: fixedIn(d.version, j.range, r.ranges) });
      } else {
        review.push({ ...base, reason: j.reason, ranges: (r.ranges || []).filter((x) => x && !x.partial).map(rangeText) });
      }
    }
  }
  const order = (a, b) => (b.exploited - a.exploited) || ((b.cvss || 0) - (a.cvss || 0)) || a.package.localeCompare(b.package);
  affected.sort(order);
  review.sort(order);
  // パッケージごとのまとめ。1つの版に何件も当たることがある（tar など）ので、上げる先は当たった件の修正版のうち一番新しいもの
  const pk = new Map();
  for (const a of affected) {
    const k = a.package + '@' + a.version;
    if (!pk.has(k)) pk.set(k, { package: a.package, version: a.version, ...(a.dev === undefined ? {} : { dev: a.dev }), cves: [], exploited: false, max_cvss: null, upgrade_to: null, no_fix: false });
    const p = pk.get(k);
    p.cves.push(a.cve);
    p.exploited = p.exploited || a.exploited;
    if (a.cvss !== null && (p.max_cvss === null || a.cvss > p.max_cvss)) p.max_cvss = a.cvss;
    if (!a.fixed_in) p.no_fix = true;
    else if (!p.upgrade_to || vcmp(a.fixed_in, p.upgrade_to) === 1) p.upgrade_to = a.fixed_in;
  }
  const packages = [...pk.values()].map((p) => {
    const { no_fix, ...rest } = p;
    return no_fix ? { ...rest, note: 'At least one of these advisories lists no fixed version. Check the advisory before upgrading.' } : rest;
  }).sort((a, b) => (b.exploited - a.exploited) || ((b.max_cvss || 0) - (a.max_cvss || 0)) || a.package.localeCompare(b.package));
  return {
    generated: meta && meta.generated || null,
    file: parsed.kind, ecosystem: eco,
    checked: seen.size,
    summary: { listed_packages: listed, affected_packages: packages.length, affected: affected.length, needs_review: review.length, skipped: parsed.skipped.length },
    packages,
    affected,
    needs_review: review,
    skipped: parsed.skipped.slice(0, MAX_SKIPPED),
    ...(parsed.skipped.length > MAX_SKIPPED ? { skipped_truncated: true } : {}),
    coverage: 'Only vulnerabilities listed on this site are checked: CVEs with CVSS 7.0+ or confirmed exploitation (CISA KEV) that have a package advisory. ' +
      'An empty "affected" list does not mean the project has no vulnerabilities; use npm audit, pip-audit or composer audit for full coverage. ' +
      '"needs_review" items could not be decided from the advisory ranges and must be checked by hand.',
    source: (meta && meta.source) || 'GitHub Advisory Database and PyPI Advisory Database (CC-BY 4.0), via OSV',
  };
}

// 依存ファイルか並びを受けて、照合の結果を返す。誤りは { error } で返す。read は api/v1/ のファイルを読む関数。
export async function run(read, origin, input) {
  const metaText = await read('deps.json');
  const indexText = metaText === null ? null : await read('pkgs.txt');
  if (metaText === null || indexText === null) return { error: 'Dependency checking is not available right now. Try again later.', unavailable: true };
  let parsed;
  try {
    if (input.packages) {
      const eco = normEco(input.ecosystem);
      if (!eco) return { error: 'ecosystem must be one of npm, PyPI, Packagist' };
      if (!Array.isArray(input.packages) || !input.packages.length) return { error: 'packages must be a non-empty array of "name@version" strings' };
      if (input.packages.length > MAX_DEPS) return { error: 'too many packages (limit ' + MAX_DEPS + ')' };
      parsed = parseList(eco, input.packages);
    } else {
      if (typeof input.content !== 'string' || !input.content.trim()) return { error: 'the dependency file is empty' };
      parsed = parseFile(input.filename, input.content);
    }
  } catch (e) {
    return { error: 'Could not read the dependency file (' + String(e && e.message || e).slice(0, 120) + '). Supported: package-lock.json, pnpm-lock.yaml, yarn.lock, requirements.txt (== pins), Pipfile.lock, poetry.lock, uv.lock, composer.lock. Pass the file name too.' };
  }
  if (!parsed.deps.length) return { error: 'No pinned dependency versions were found in the file.', skipped: parsed.skipped.slice(0, MAX_SKIPPED) };
  try {
    return checkDeps(loadIndex(indexText), parsed, origin, JSON.parse(metaText));
  } catch (e) {
    return { error: String(e && e.message || e).slice(0, 200) };
  }
}
