"""新着と追記のあったページを、IndexNow で検索エンジン（Bing など）に知らせる

公開（Cloudflare Pages への反映）が済んでから実行する。鍵ファイルと新しいページが
公開先に無いうちに送ると、相手側の確認に通らないため。

使い方:
  python run.py --changed-out changed.txt     変わったページのURLを書き出す
  python indexnow.py --urls changed.txt       それを送る

鍵は config.json の indexnow_key。サイト直下の「鍵.txt」として公開される値で、秘密ではない。
送信に失敗しても、更新の処理全体は止めない（終了コードは常に0）。
"""
import argparse
import json
import os
import urllib.error
import urllib.request
from urllib.parse import urlsplit

ENDPOINT = "https://api.indexnow.org/indexnow"
MAX_URLS = 10000  # 1回の送信で受け付けられる上限

ap = argparse.ArgumentParser()
ap.add_argument("--config", default="config.json")
ap.add_argument("--urls", required=True)
ap.add_argument("--dry-run", action="store_true", help="送らずに、送る内容だけ表示する")
a = ap.parse_args()

with open(a.config, encoding="utf-8") as f:
    cfg = json.load(f)
key = cfg.get("indexnow_key")
urls = []
if os.path.exists(a.urls):
    with open(a.urls, encoding="utf-8") as f:
        urls = [u.strip() for u in f if u.strip()]

if not key:
    print("[info] IndexNow: indexnow_key が未設定のため送りません")
elif cfg.get("demo"):
    print("[info] IndexNow: サンプル表示のため送りません")
elif not urls:
    print("[info] IndexNow: 新着・追記が無いため送りません")
else:
    base = cfg["site_url"].rstrip("/")
    body = {"host": urlsplit(base).netloc, "key": key, "keyLocation": f"{base}/{key}.txt", "urlList": urls[:MAX_URLS]}
    if a.dry_run:
        print(json.dumps(body, ensure_ascii=False, indent=1))
    else:
        req = urllib.request.Request(ENDPOINT, data=json.dumps(body).encode("utf-8"),
                                     headers={"content-type": "application/json; charset=utf-8"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                # 200 は受理、202 は受理（鍵の確認待ち）
                print(f"[info] IndexNow: {len(body['urlList'])}件のURLを通知（応答 {r.status}）")
        except urllib.error.HTTPError as e:
            print(f"[warn] IndexNow: 通知に失敗（応答 {e.code}）: {e.read()[:200].decode('utf-8', 'replace')}")
        except Exception as e:  # 通信の失敗で更新を止めない
            print(f"[warn] IndexNow: 通知に失敗: {e}")
