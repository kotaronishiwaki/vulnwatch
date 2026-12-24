"""依存ファイルの照合（有料APIの /api/v1/deps）が使う、
パッケージごとの「影響するバージョンの範囲」を用意する。

取得元: OSV（https://osv.dev）の一括データ（エコシステムごとの all.zip）。
使うのは GitHub Advisory Database（GHSA-…）と PyPI Advisory Database（PYSEC-…）の記録だけ
（どちらも CC-BY 4.0。出典の表記が要る。悪性パッケージの MAL-… などは使わない）。
そのうち、別名に CVE番号があり、その CVE がこのサイトに掲載中の件だけを残す
（このサイトの掲載基準「CVSS 7.0以上、または悪用確認済み」のまま。全部の脆弱性を見る道具ではない）。

NVD の範囲（facts.affected、CPE の製品名）とは別に持つ。npm や PyPI のパッケージ名は
CPE の製品名と一致しないことが多く（@angular/core と angular など）、エコシステムの名前で引くほうが確かなため。

  data/osv.json      取得の結果（CVE番号 → パッケージと範囲）。毎時の実行で、refresh_hours ごとに取り直す
  api/v1/pkgs.txt    関数が読む索引。1行が「1件 × 1パッケージ」のタブ区切りで、エコシステムと名前の順:
                       エコシステム, 名前（正規化）, CVE番号, スコア, 悪用確認(0/1), EPSS, 勧告の番号, 範囲のJSON, 題名
  api/v1/deps.json   索引の作成日時、件数、出典

範囲の形は NVD の範囲と同じ略号（si 以上、se より後、ei 以下、ee より前、eq ちょうど）。
条件の無い範囲 {} は「すべての版」。
"""
import json
import os
import re
import tempfile
import time
import urllib.request
import zipfile
from datetime import datetime, timezone

from . import paidapi, sources

BASE = "https://osv-vulnerabilities.storage.googleapis.com"
ECOSYSTEMS = ("npm", "PyPI", "Packagist")
PREFIXES = ("GHSA-", "PYSEC-")  # 使う記録（ライセンスを確かめたもの）
ATTRIBUTION = ("GitHub Advisory Database (CC-BY 4.0, https://github.com/github/advisory-database) and "
               "PyPI Advisory Database (CC-BY 4.0, https://github.com/pypa/advisory-database), via OSV (https://osv.dev)")
REFRESH_HOURS = 6
MAX_EQ = 200  # 範囲が無く、版の一覧だけがある記録で、残す版の数


def enabled(cfg):
    """有料API（x402）の道筋の1つなので、有料APIが有効なときだけ動かす。"""
    return bool((cfg.get("deps") or {}).get("enabled")) and paidapi.enabled(cfg)


def path(root):
    return os.path.join(root, "osv.json")


def norm_name(eco, name):
    """名前の正規化。PyPI は PEP 503（大文字小文字と - _ . を区別しない）、ほかは小文字。"""
    n = str(name).strip().lower()
    if eco == "PyPI":
        n = re.sub(r"[-_.]+", "-", n)
    return n


def ranges_of(aff):
    """OSV の affected 1つ分を、範囲の並びにする。返り値: (範囲の並び, 範囲が不完全か)。
    SEMVER と ECOSYSTEM の範囲だけを読む（GIT の範囲はコミットの番号なので使えない）。"""
    out, partial = [], False
    for g in aff.get("ranges") or []:
        if g.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        cur = None
        for ev in g.get("events") or []:
            if "introduced" in ev:
                if cur is not None:  # 閉じないまま次が始まった。そこまでを開いた範囲として残す
                    out.append(cur)
                v = str(ev["introduced"])
                cur = {} if v in ("0", "") else {"si": v}
            elif cur is not None and ("fixed" in ev or "limit" in ev):
                cur["ee"] = str(ev.get("fixed") or ev.get("limit"))
                out.append(cur)
                cur = None
            elif cur is not None and "last_affected" in ev:
                cur["ei"] = str(ev["last_affected"])
                out.append(cur)
                cur = None
        if cur is not None:  # 修正版が無い（今の版まで影響）
            out.append(cur)
    if not out and aff.get("versions"):  # 範囲が無く、影響する版の一覧だけがある
        vs = [str(v) for v in aff["versions"]]
        out = [{"eq": v} for v in vs[:MAX_EQ]]
        partial = len(vs) > MAX_EQ
    if not out:
        partial = True
    # 同じ範囲を重ねない
    seen, uniq = set(), []
    for r in out:
        k = json.dumps(r, sort_keys=True)
        if k not in seen:
            seen.add(k)
            uniq.append(r)
    return uniq, partial


def parse_zip(data, eco, wanted):
    """1つのエコシステムの all.zip から、wanted（CVE番号の集合）に当たる記録を読む。
    返り値: {CVE番号: [{e, p, g, r, partial}]}"""
    found = {}
    with zipfile.ZipFile(data) as z:
        for n in z.namelist():
            if not n.startswith(PREFIXES):
                continue
            try:
                rec = json.loads(z.read(n))
            except ValueError:
                continue
            if rec.get("withdrawn"):
                continue
            cves = sorted({a for a in [rec.get("id", "")] + (rec.get("aliases") or []) if a in wanted})
            if not cves:
                continue
            for aff in rec.get("affected") or []:
                pkg = aff.get("package") or {}
                if pkg.get("ecosystem") != eco or not pkg.get("name"):
                    continue
                rs, partial = ranges_of(aff)
                for c in cves:
                    found.setdefault(c, []).append({"e": eco, "p": norm_name(eco, pkg["name"]), "g": rec["id"],
                                                    "r": rs, "partial": partial})
    return found


def _merge(entries):
    """同じ CVE・同じパッケージの記録（GHSA と PYSEC の両方にあるなど）を1つにまとめる。"""
    by = {}
    for x in entries:
        k = (x["e"], x["p"])
        if k not in by:
            by[k] = {"e": x["e"], "p": x["p"], "g": [], "r": [], "partial": False}
        y = by[k]
        if x["g"] not in y["g"]:
            y["g"].append(x["g"])
        for r in x["r"]:
            if r not in y["r"]:
                y["r"].append(r)
        y["partial"] = y["partial"] or x["partial"]
    out = list(by.values())
    for y in out:
        y["g"].sort()
    return sorted(out, key=lambda y: (y["e"], y["p"]))


def _download(eco):
    """all.zip を一時ファイルに落とす。返り値: ファイルのオブジェクト（失敗なら None）。
    npm は 200MB を超えるので、メモリに丸ごと読まない。"""
    fx = os.environ.get("FIXTURES")
    if fx:
        p = os.path.join(fx, "osv", f"{eco}.zip")
        return open(p, "rb") if os.path.exists(p) else None
    url = f"{BASE}/{eco}/all.zip"
    for i in range(3):
        try:
            tmp = tempfile.TemporaryFile()
            req = urllib.request.Request(url, headers={"User-Agent": sources.UA})
            with urllib.request.urlopen(req, timeout=120) as r:
                while True:
                    chunk = r.read(1 << 20)
                    if not chunk:
                        break
                    tmp.write(chunk)
            tmp.seek(0)
            return tmp
        except Exception as e:  # 取れなければ前回の結果を使い続ける
            print(f"[warn] OSV {eco} の取得に失敗: {e}")
            time.sleep(5 * (i + 1))
    return None


def load(root):
    try:
        with open(path(root), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def due(saved, cfg, now):
    """取り直す時か。前回から refresh_hours が経ったとき（試験のときは毎回）。"""
    if not saved.get("fetched"):
        return True
    hours = (cfg.get("deps") or {}).get("refresh_hours", REFRESH_HOURS)
    last = datetime.strptime(saved["fetched"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    age = (now - last).total_seconds() / 3600
    return age >= hours or os.environ.get("FIXTURES") is not None


def refresh(root, items, cfg, now):
    """掲載中の件について、OSV の範囲を取り直して data/osv.json に保存する。返り値: 範囲のある CVE の数。"""
    d = cfg.get("deps") or {}
    if not enabled(cfg):
        return 0
    saved = load(root)
    wanted = set(items)
    if not due(saved, cfg, now):
        return len(saved.get("by_cve") or {})
    found, ok = {}, []
    for eco in d.get("ecosystems") or ECOSYSTEMS:
        f = _download(eco)
        if f is None:
            # 取れなかったエコシステムは、前回の結果をそのまま残す
            for c, xs in (saved.get("by_cve") or {}).items():
                for x in xs:
                    if x["e"] == eco and c in wanted:
                        found.setdefault(c, []).append(dict(x))
            continue
        try:
            with f:
                for c, xs in parse_zip(f, eco, wanted).items():
                    found.setdefault(c, []).extend(xs)
            ok.append(eco)
        except (zipfile.BadZipFile, OSError) as e:
            print(f"[warn] OSV {eco} の読み込みに失敗: {e}")
    if not ok:
        print("[warn] 依存ファイルの照合: OSV からどれも取れなかったため、前回の範囲を使います")
        return len(saved.get("by_cve") or {})
    by_cve = {c: _merge(xs) for c, xs in sorted(found.items())}
    out = {"fetched": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "ecosystems": ok, "source": ATTRIBUTION, "by_cve": by_cve}
    with open(path(root), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=0, sort_keys=True)
    n = sum(len(v) for v in by_cve.values())
    print(f"[info] 依存ファイルの照合: OSV（{', '.join(ok)}）から {len(by_cve)}件の CVE、{n}個のパッケージの範囲を取り直しました")
    return len(by_cve)


def _clean(s):
    return " ".join(str(s or "").split())  # タブと改行を消す（区切りに使うため）


def write(out, cfg, items, root, now):
    """関数が読む索引を out/api/v1/ に書く。返り値: 索引の行数（無効なら 0）。"""
    if not enabled(cfg):
        return 0
    saved = load(root)
    rows = []
    examples = []  # 見本に使える、実際に該当する組み合わせ（x402 の一覧の検査が実際に呼ぶため）
    for c, xs in (saved.get("by_cve") or {}).items():
        it = items.get(c)
        if not it:  # 掲載から外れた件は入れない
            continue
        f = it["facts"]
        score = f["cvss"]["score"] if f.get("cvss") else ""
        epss = f["epss"]["score"] if f.get("epss") else ""
        title = _clean((it.get("summary") or {}).get("title") or c)
        for x in xs:
            rs = x["r"] if not x["partial"] else x["r"] + [{"partial": True}]
            if "\t" in x["p"] or "\n" in x["p"]:
                continue
            for r in x["r"]:
                if r.get("si", "")[:1].isdigit() and r.get("ee") and "," not in x["p"]:
                    examples.append((0 if f.get("kev") else 1, -(score or 0), x["e"], x["p"], c, r["si"], r["ee"]))
                    break
            rows.append((x["e"], x["p"], c, "\t".join((
                x["e"], x["p"], c, str(score), "1" if f.get("kev") else "0", str(epss), ",".join(x["g"]),
                json.dumps(rs, ensure_ascii=False, separators=(",", ":")), title))))
    rows.sort(key=lambda r: r[:3])
    ex = min(examples) if examples else None
    root_out = os.path.join(out, "api", "v1")
    os.makedirs(root_out, exist_ok=True)
    with open(os.path.join(root_out, "pkgs.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("".join(r[3] + "\n" for r in rows))
    with open(os.path.join(root_out, "deps.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump({
            "generated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "osv_fetched": saved.get("fetched"),
            "ecosystems": saved.get("ecosystems") or [],
            "cves": len({r[2] for r in rows}),
            "packages": len({(r[0], r[1]) for r in rows}),
            "rows": len(rows),
            "source": ATTRIBUTION,
            "example": ({"ecosystem": ex[2], "package": ex[3], "id": ex[4], "version": ex[5], "fixed_in": ex[6],
                         "cvss": -ex[1] or None, "exploited": ex[0] == 0} if ex else None),
        }, fh, ensure_ascii=False)
    return len(rows)
