"""保存済みの件に、影響するバージョンの範囲（facts.affected）を足す。

範囲の保存は 2026-12-16 に始めたので、それより前に保存した件には無い。
1回の実行で少しずつ NVD から取り直し、追記も更新日時も変えずに範囲だけを足す。
全部に行き渡れば、取り直す件が無くなって何もしなくなる
（NVD があとから範囲を付けた件は、通常の取得で入る）。
"""
import os
import time

from . import sources, store

PER_RUN = 250   # 1回の実行で取り直す件数の既定（filters.affected_backfill）
MAX_SECONDS = 420  # これを超えたら、その回は打ち切る（毎時の実行を長引かせない）
MAX_TRIES = 3   # 取れなかった件（取り下げられたCVEなど）を諦めるまでの回数


def run(root, items, cfg, now):
    """items（掲載中の件）のうち、まだ NVD の範囲を見ていない件を取り直す。返り値: 範囲を見た件数。"""
    n = cfg.get("filters", {}).get("affected_backfill", PER_RUN)
    if not os.environ.get("NVD_API_KEY") and not os.environ.get("FIXTURES"):
        n = min(n, 20)  # キーが無いと1件に6秒かかる
    todo = [it for it in items.values() if not it.get("affected_at") and it.get("affected_tries", 0) < MAX_TRIES]
    # 悪用確認済みの件、次に更新の新しい件から
    todo.sort(key=lambda i: i["updated"], reverse=True)
    todo.sort(key=lambda i: 0 if i["facts"].get("kev") else 1)
    stamp, start, done = now.strftime("%Y-%m-%dT%H:%M:%SZ"), time.monotonic(), 0
    for it in todo[:n]:
        if time.monotonic() - start > MAX_SECONDS:
            break
        rec = sources.fetch_nvd_by_id(it["id"])
        if rec is None:
            it["affected_tries"] = it.get("affected_tries", 0) + 1
        else:
            it["facts"]["affected"] = rec.get("affected") or []
            it["facts"]["affected_more"] = bool(rec.get("affected_more"))
            it["affected_at"] = stamp
            done += 1
        store.save(root, it)
    left = len(todo) - done
    if todo:
        print(f"[info] バージョンの範囲: {done}件を NVD から取り直しました（残り {left}件）")
    return done
