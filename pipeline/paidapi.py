"""AIエージェント向けの有料API（x402）が読むデータを作る。応答するのは functions/api/v1/[[path]].js。

  api/v1/meta.json    支払いの条件（受け取り先、金額、ネットワーク、facilitator）と件数
  api/v1/index.txt    検索用の索引。1行1件のタブ区切りで、更新の新しい順:
                        CVE番号, 分割ファイルの番号, スコア, 悪用確認(0/1), 更新日時, 照合用の文（小文字）
  api/v1/affected.txt バージョン照合用の索引。1行が「1件 × 1製品」のタブ区切りで、製品の識別子の順:
                        製品, 開発元, CVE番号, 分割ファイルの番号, スコア, 悪用確認(0/1), 範囲が不完全か(0/1), 範囲のJSON
  api/v1/d/番号.jsonl  記録の本体（aifeed.record に、影響するバージョンの範囲を足した形）。SHARD 件ごとに分ける

無料のデータ（aifeed.py）には、バージョンの範囲を入れない。有料APIだけの価値として残す。

/api/v1/ 以下は Functions が先に受けるので、これらのファイルは外から直接は取れない。
config.json の x402.enabled が true で、受け取り先（pay_to）が入っているときだけ作る。
作らなければ、APIは「提供していません」と答える。
"""
import json
import os
from decimal import Decimal

from . import names
from .aifeed import record

SHARD = 250       # 分割ファイル1つに入れる件数（1回の応答で読む量を小さくする）
MAX_ITEMS = 5000  # 索引に入れる件数の既定（x402.max_items）。無料枠の処理時間に収めるため絞る


def enabled(cfg):
    x = cfg.get("x402") or {}
    return bool(x.get("enabled") and x.get("pay_to"))


CHAINS = {"eip155:8453": "Base", "eip155:84532": "Base Sepolia（テストネット）"}  # 案内に出すチェーンの名前


def terms(cfg):
    """支払いの条件。x402 v2 の PaymentRequirements にそのまま入る値と、facilitator のURL。"""
    x = cfg["x402"]
    amount = Decimal(str(x.get("price", "0.01"))) * (10 ** int(x.get("asset_decimals", 6)))
    if amount != amount.to_integral_value() or amount <= 0:
        raise ValueError(f'x402.price が不正です: {x.get("price")}')
    return {
        "price": str(x.get("price", "0.01")),
        "currency": x.get("asset_symbol", "USDC"),  # 表示用。署名に使う名前（asset_name）とは別（Base の USDC は "USD Coin"）
        "chain": CHAINS.get(x.get("network", "eip155:84532"), x.get("network", "")),
        "facilitator": x.get("facilitator", "https://x402.org/facilitator").rstrip("/"),
        "requirements": {
            "scheme": "exact",
            "network": x.get("network", "eip155:84532"),
            "amount": str(int(amount)),  # 通貨の最小単位（USDC は小数6桁）
            "asset": x["asset"],
            "payTo": x["pay_to"],
            "maxTimeoutSeconds": 60,
            "extra": {"name": x.get("asset_name", "USDC"), "version": str(x.get("asset_version", "2"))},
        },
    }


RANGE_KEYS = (("eq", "version"), ("si", "versionStartIncluding"), ("se", "versionStartExcluding"),
              ("ei", "versionEndIncluding"), ("ee", "versionEndExcluding"))
MAX_SHOWN = 50  # 1件の記録に入れる範囲の数（照合用の索引には、保存してある全部を入れる）


def paid_record(cfg, it):
    """有料APIが返す1件の記録。無料の記録に、影響するバージョンの範囲（NVD の項目名のまま）を足す。
    affected が null の件は、NVD の範囲をまだ見ていない。"""
    r, f = record(cfg, it), it["facts"]
    aff = f.get("affected") or []
    if not it.get("affected_at"):
        r["affected"] = None
    else:
        r["affected"] = [{"vendor": a["v"], "product": a["p"], **{name: a[k] for k, name in RANGE_KEYS if k in a}}
                         for a in aff[:MAX_SHOWN]]
        r["affected_truncated"] = bool(f.get("affected_more")) or len(aff) > MAX_SHOWN
    return r


def affected_lines(picked):
    """バージョン照合用の索引の行。picked は (件, 分割ファイルの番号) の並び。"""
    rows = []
    for order, (it, shard) in enumerate(picked):
        f = it["facts"]
        groups = {}
        for a in f.get("affected") or []:
            groups.setdefault((a["p"].lower(), a["v"].lower()), []).append({k: v for k, v in a.items() if k not in ("v", "p")})
        partial = 1 if (f.get("affected_more") or not it.get("affected_at")) else 0
        if not it.get("affected_at"):  # 範囲をまだ見ていない件は、製品名だけ分かっている。「判定できない」として入れる
            for p in f.get("products") or []:
                groups.setdefault((p["cpe_product"].lower(), p["cpe_vendor"].lower()), [])
        for (prod, vendor), ranges in groups.items():
            if "\t" in prod or "\t" in vendor:
                continue
            c = f.get("cvss")
            rows.append((prod, vendor, order, "\t".join((
                prod, vendor, it["id"], str(shard), str(c["score"]) if c else "", "1" if f.get("kev") else "0", str(partial),
                json.dumps(ranges, ensure_ascii=False, separators=(",", ":"))))))
    rows.sort(key=lambda r: r[:3])
    return [r[3] for r in rows]


def example_check(picked):
    """バージョン照合の見本に使う「製品@版」。実際に該当する組み合わせを1つ選ぶ（一覧の検査が実際に呼ぶため）。"""
    for want_kev in (True, False):
        for it, _ in picked:
            if want_kev and not it["facts"].get("kev"):
                continue
            for a in it["facts"].get("affected") or []:
                v = a.get("si") or a.get("eq")
                if v and "ee" in a and v[:1].isdigit():
                    return {"package": a["p"], "version": v, "fixed_in": a["ee"], "vendor": a["v"], "id": it["id"]}
    for it, _ in picked:  # 範囲のある件がまだ無いとき。製品名が分かっている件を使う（判定は「判定できない」になる）
        for p in it["facts"].get("products") or []:
            return {"package": p["cpe_product"], "version": "1.0", "fixed_in": None, "vendor": p["cpe_vendor"], "id": it["id"]}
    return None


def example(cfg, it):
    """x402 の一覧（Bazaar）に見せる応答の見本。実際の1件を、長い項目だけ短くしたもの。
    402 の応答（ヘッダーにも入る）に毎回付くので、小さくしておく。"""
    r = paid_record(cfg, it)
    r["affected"] = (r["affected"] or [])[:2]
    cut = lambda s, n: s if len(s) <= n else s[:n] + "…"
    r["summary_ja"], r["description_en"] = cut(r["summary_ja"], 80), cut(r["description_en"], 200)
    r["updates"], r["refs"], r["products"] = r["updates"][:1], r["refs"][:1], r["products"][:2]
    return r


def _hay(it):
    f = it["facts"]
    prods = " ".join(names.search_text(p) for p in (f.get("products") or [])[:8])
    text = " ".join([it["id"], it["summary"]["title"], prods, (f.get("desc_en") or "")[:300]])
    return " ".join(text.split()).lower()  # タブと改行を消す（区切りに使うため）


def write(out, cfg, ordered, now):
    """有料API用のファイルを out に書き出す。返り値: 索引に入れた件数（無効なら 0）。"""
    if not enabled(cfg):
        return 0
    n = (cfg.get("x402") or {}).get("max_items", MAX_ITEMS)
    first = sorted(ordered, key=lambda i: 0 if i["facts"].get("kev") else 1)[:n]  # 悪用確認済みは必ず入れる
    keep = {i["id"] for i in first}
    picked = [i for i in ordered if i["id"] in keep]  # 更新の新しい順のまま

    root = os.path.join(out, "api", "v1")
    os.makedirs(os.path.join(root, "d"), exist_ok=True)

    def w(path, text):
        with open(os.path.join(root, path), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)

    lines, placed = [], []
    for k in range(0, len(picked), SHARD):
        part = picked[k:k + SHARD]
        w(f"d/{k // SHARD}.jsonl", "".join(
            json.dumps(paid_record(cfg, it), ensure_ascii=False, separators=(",", ":")) + "\n" for it in part))
        for it in part:
            c = it["facts"].get("cvss")
            placed.append((it, k // SHARD))
            lines.append("\t".join(str(x) for x in (
                it["id"], k // SHARD, c["score"] if c else "", 1 if it["facts"].get("kev") else 0, it["updated"], _hay(it))))
    w("index.txt", "\n".join(lines) + "\n")
    w("affected.txt", "\n".join(affected_lines(placed)) + "\n")
    w("meta.json", json.dumps({
        "site": cfg["site_name"], "generated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "count": len(picked), **terms(cfg),
        # バージョンの範囲を NVD で見た件数（残りは、保存済みの件を取り直している途中）
        "with_ranges": sum(1 for i in picked if i.get("affected_at")),
        # 支払いが確定した呼び出しを関数が記録するか（Cloudflare に KV の結び付け PAID_LOG があるときだけ残る）
        "log": bool(cfg["x402"].get("log_calls")),
        "example_check": example_check(placed),
        # 見本には、悪用確認済みでスコアのある件を使う（悪用確認済みの件は索引から外れない）
        "example": example(cfg, next((i for i in picked if i["facts"].get("kev") and i["facts"].get("cvss")), picked[0])) if picked else None,
    }, ensure_ascii=False))
    return len(picked)
