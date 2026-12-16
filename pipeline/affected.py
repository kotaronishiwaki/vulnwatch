"""保存済みの件に、影響するバージョンの範囲（facts.affected）を足す。

範囲の保存は 2026-12-16 に始めたので、それより前に保存した件には無い。
1回の実行で少しずつ NVD から取り直し、追記も更新日時も変えずに範囲だけを足す。
全部に行き渡れば、取り直す件が無くなって何もしなくなる
（NVD があとから範囲を付けた件は、通常の取得で入る）。
"""
import json
import os
import time
import urllib.parse

from . import sources, store

PER_RUN = 250   # 1回の実行で取り直す件数の既定（filters.affected_backfill）
MAX_SECONDS = 420  # これを超えたら、その回は打ち切る（毎時の実行を長引かせない）
MAX_FAILS = 3   # 続けてこの回数だけ取得に失敗したら、NVD が不調とみて、その回は打ち切る


def _lookup(cve_id):
    """NVD から1件を引く。返り値: 記録（範囲つき）。NVD に無い・取り下げ済みなら {}。取得に失敗したら None。

    sources.fetch_nvd_by_id は、失敗のたびに待って3回やり直す。NVD が不調のときに件数ぶん繰り返すと
    毎時の実行が制限時間を超えるので、ここでは1回だけ試し、失敗は呼び出し側で数える。"""
    if os.environ.get("FIXTURES"):
        return sources.fetch_nvd_by_id(cve_id) or {}
    headers = {"apiKey": os.environ["NVD_API_KEY"]} if os.environ.get("NVD_API_KEY") else {}
    body = sources.http_get(f"{sources.NVD_URL}?cveId={urllib.parse.quote(cve_id)}", headers, tries=1, timeout=20)
    time.sleep(1 if headers else 6)  # NVDの利用制限に合わせる
    if not body:
        return None
    try:
        vs = json.loads(body).get("vulnerabilities", [])
    except ValueError:
        return None
    return (sources.norm_nvd(vs[0]) if vs else None) or {}


def run(root, items, cfg, now):
    """items（掲載中の件）のうち、まだ NVD の範囲を見ていない件を取り直す。返り値: 範囲を見た件数。"""
    n = cfg.get("filters", {}).get("affected_backfill", PER_RUN)
    if not os.environ.get("NVD_API_KEY") and not os.environ.get("FIXTURES"):
        n = min(n, 20)  # キーが無いと1件に6秒かかる
    todo = [it for it in items.values() if not it.get("affected_at")]
    # 悪用確認済みの件、次に更新の新しい件から
    todo.sort(key=lambda i: i["updated"], reverse=True)
    todo.sort(key=lambda i: 0 if i["facts"].get("kev") else 1)
    stamp, start, done, fails = now.strftime("%Y-%m-%dT%H:%M:%SZ"), time.monotonic(), 0, 0
    for it in todo[:n]:
        if time.monotonic() - start > MAX_SECONDS:
            break
        rec = _lookup(it["id"])
        if rec is None:  # 取得の失敗。この件は次の実行でやり直す
            fails += 1
            if fails >= MAX_FAILS:
                print("[warn] バージョンの範囲: NVD からの取得に続けて失敗したため、今回は打ち切ります")
                break
            continue
        fails = 0
        # NVD に無い件（取り下げなど）も、見たことを残して取り直さない
        it["facts"]["affected"] = rec.get("affected") or it["facts"].get("affected") or []
        it["facts"]["affected_more"] = bool(rec.get("affected_more"))
        it["affected_at"] = stamp
        it.pop("affected_tries", None)  # 以前の作りが付けた印。もう使わない
        done += 1
        store.save(root, it)
    left = len(todo) - done
    if todo:
        print(f"[info] バージョンの範囲: {done}件を NVD から取り直しました（残り {left}件）")
    return done
