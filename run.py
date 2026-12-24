"""1回分の更新を実行する: 取得 → 統合と追記 → AI要約 → サイト生成 → 投稿と通知

使い方:
  python run.py                      本番の取得元から取得
  FIXTURES=fixtures/run1 python run.py --config config.demo.json   サンプルで試す
"""
import argparse
import json
import os

from pipeline import affected, build, notify, osv, sources, store, summarize

ap = argparse.ArgumentParser()
ap.add_argument("--config", default="config.json")
ap.add_argument("--data", default="data")
ap.add_argument("--out", default="public")
ap.add_argument("--no-notify", action="store_true")
ap.add_argument("--changed-out", help="新着と追記のあったページのURLを書き出す先（indexnow.py が公開後に読む）")
a = ap.parse_args()

with open(a.config, encoding="utf-8") as f:
    cfg = json.load(f)

now = sources.utcnow()
os.makedirs(a.data, exist_ok=True)
known = set(store.load_all(a.data))
collected = sources.collect(now, cfg, known)
events = store.merge(a.data, collected, now)
stored = store.load_all(a.data)
items = {k: it for k, it in stored.items() if store.visible(it, cfg)}  # 基準外は保存だけして載せない
summarize.run(items, cfg, lambda it: store.save(a.data, it))
affected.run(a.data, items, cfg, now)  # 保存済みの件に、影響するバージョンの範囲を少しずつ足す
osv.refresh(a.data, items, cfg, now)  # 依存ファイルの照合に使う、パッケージごとの範囲（OSV）。refresh_hours ごと
cfg["_jvn_up"] = sources.jvn_pages_up(items.values())
if not cfg["_jvn_up"]:
    print("[info] JVN iPedia の記事ページが開けないため、出典のJVNはリンクにしません")
n_items, n_prod = build.build(a.data, a.out, cfg, items, now)
new = sum(1 for e in events if e["kind"] == "new")
print(f"[done] 取得 {len(collected)}件 / 新着 {new}件 / 追記 {len(events) - new}件 / 掲載 {n_items}件（基準外で非掲載 {len(stored) - len(items)}件） / 製品ページ {n_prod}")
if a.changed_out:
    # 掲載中の件だけ。1件でも変われば、トップと製品別の一覧も変わっている
    changed = list(dict.fromkeys(store.public_url(cfg, f'v/{e["cve"]}.html') for e in events if e["cve"] in items))
    if changed:
        changed = [store.public_url(cfg), store.public_url(cfg, "products.html")] + changed
    with open(a.changed_out, "w", encoding="utf-8", newline="\n") as f:
        f.write("".join(u + "\n" for u in changed))
if not a.no_notify:
    notify.social(a.data, cfg, items, events, now, a.out)
    if cfg.get("alerts", {}).get("enabled"):
        notify.alerts(cfg, items, events)
