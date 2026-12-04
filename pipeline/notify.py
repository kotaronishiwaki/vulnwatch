"""拡散（SNS自動投稿）と集金（有料メール通知）。

SNSへは、1日1回の前日のまとめと、悪用が確認された件だけを投稿する。

どちらも、認証情報が環境変数に無いときは送信せず、送る予定の内容を表示するだけ。
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import smtplib
import time
import urllib.parse
import urllib.request
from datetime import timedelta
from email.mime.text import MIMEText

from . import names
from .build import JST, day_counts, day_desc, day_ja, jst, kev_by_day, og_image
from .store import public_url, sev_ja


# ---------- 投稿文 ----------

def post_text(cfg, it, ev):
    f, s = it["facts"], it["summary"]
    c = f.get("cvss")
    head = "【追記】" if ev["kind"] == "update" else ("【悪用確認】" if f.get("kev") else f"【{sev_ja((c or {}).get('severity'))}】")
    bits = [f"{head}{s['title']}", it["id"] + (f" / CVSS {c['score']}" if c else "")]
    if ev["kind"] == "update" and ev["changes"]:
        bits.append(ev["changes"][0])
    url = public_url(cfg, f'v/{it["id"]}.html')
    tags = " ".join("#" + t for t in cfg.get("social", {}).get("hashtags", []))
    body = "\n".join(bits)
    room = 250 - len(tags)  # Xは日本語140字相当。URLは別に数えられるので本文を短めに保つ
    if len(body) > room // 2:
        body = body[: room // 2 - 1] + "…"
    return body, url, tags


# ---------- Bluesky ----------

def _json_post(url, data, headers=None):
    h = {"content-type": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=json.dumps(data).encode(), headers=h)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read() or b"{}")


BSKY_BLOB_MAX = 950_000  # Bluesky が受け取る画像は1MBまで


def _card(out, name, title, desc):
    """リンクカードの材料（題、説明、画像のパス）。画像は生成済みの共有用画像を使い、無ければ画像なし。"""
    p = os.path.join(out, "og", name) if out else ""
    return {"title": title, "desc": desc, "image": p if p and os.path.exists(p) else None}


def post_bluesky(body, url, tags, card=None):
    ses = _json_post("https://bsky.social/xrpc/com.atproto.server.createSession",
                     {"identifier": os.environ["BSKY_HANDLE"], "password": os.environ["BSKY_APP_PASSWORD"]})
    text = f"{body}\n{url}"
    start = len((body + "\n").encode())
    rec = {"$type": "app.bsky.feed.post", "text": text, "langs": ["ja"],
           "createdAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "facets": [{"index": {"byteStart": start, "byteEnd": start + len(url.encode())},
                       "features": [{"$type": "app.bsky.richtext.facet#link", "uri": url}]}]}
    if card:
        # Bluesky はリンク先の画像を自分では取りに行かないので、カードの中身をこちらから渡す
        ext = {"uri": url, "title": card["title"], "description": card["desc"]}
        img = card["image"]
        if img and os.path.getsize(img) <= BSKY_BLOB_MAX:
            try:
                with open(img, "rb") as f:
                    req = urllib.request.Request(
                        "https://bsky.social/xrpc/com.atproto.repo.uploadBlob", data=f.read(),
                        headers={"content-type": "image/jpeg", "authorization": "Bearer " + ses["accessJwt"]})
                with urllib.request.urlopen(req, timeout=30) as r:
                    ext["thumb"] = json.loads(r.read())["blob"]
            except Exception as e:  # 画像を送れなくても、投稿そのものは出す
                print(f"[warn] Bluesky への画像の送信に失敗: {e}")
        rec["embed"] = {"$type": "app.bsky.embed.external", "external": ext}
    _json_post("https://bsky.social/xrpc/com.atproto.repo.createRecord",
               {"repo": ses["did"], "collection": "app.bsky.feed.post", "record": rec},
               {"authorization": "Bearer " + ses["accessJwt"]})


# ---------- X (OAuth 1.0a) ----------

def post_x(body, url, tags, card=None):
    # X はリンク先のページの og:image を自分で読んでカードを作るので、card は使わない
    api = "https://api.twitter.com/2/tweets"
    q = lambda s: urllib.parse.quote(str(s), safe="")
    o = {"oauth_consumer_key": os.environ["X_API_KEY"], "oauth_nonce": secrets.token_hex(16),
         "oauth_signature_method": "HMAC-SHA1", "oauth_timestamp": str(int(time.time())),
         "oauth_token": os.environ["X_ACCESS_TOKEN"], "oauth_version": "1.0"}
    base = "&".join(["POST", q(api), q("&".join(f"{q(k)}={q(v)}" for k, v in sorted(o.items())))])
    key = f'{q(os.environ["X_API_SECRET"])}&{q(os.environ["X_ACCESS_SECRET"])}'
    o["oauth_signature"] = base64.b64encode(hmac.new(key.encode(), base.encode(), hashlib.sha1).digest()).decode()
    auth = "OAuth " + ", ".join(f'{q(k)}="{q(v)}"' for k, v in sorted(o.items()))
    _json_post(api, {"text": f"{body}\n{url} {tags}".strip()}, {"authorization": auth})


def daily_text(cfg, items, now, out=None):
    """前日（日本時間）に掲載した件のまとめ。件数は保存データから数える。返り値: (記録用のキー, 本文, URL, タグ, カード)

    前日の掲載が無い日は None（日別のページが無いので紹介しない）。
    """
    day = (now.astimezone(JST) - timedelta(days=1)).strftime("%Y-%m-%d")
    sub = [it for it in items.values() if jst(it["first_seen"], "%Y-%m-%d") == day]
    if not sub:
        return None
    total, crit, kev = day_counts(sub, kev_by_day(items.values()).get(day, []))  # 悪用確認は、その日に確認された件
    body = f"【{int(day[5:7])}/{int(day[8:])}の脆弱性まとめ】\n掲載 {total}件 / 緊急 {crit}件 / 悪用確認 {kev}件"
    tags = " ".join("#" + t for t in cfg.get("social", {}).get("hashtags", []))
    card = _card(out, f"d-{day}.jpg", f"{day_ja(day)}の脆弱性", day_desc(day, total, crit, kev))
    return f"daily#{day}", body, public_url(cfg, f"d/{day}.html"), tags, card


def _send(key, body, url, tags, card=None):
    """登録済みの投稿先へ送る。返り値: 記録してよいか（どこかに送れた、または投稿先が未登録）"""
    sent = tried = False
    for name, fn, need in (("Bluesky", post_bluesky, "BSKY_APP_PASSWORD"), ("X", post_x, "X_ACCESS_SECRET")):
        if not os.environ.get(need):
            continue
        tried = True
        try:
            fn(body, url, tags, card)
            sent = True
            print(f"[social] {name} に投稿: {key}")
        except Exception as e:
            print(f"[warn] {name} への投稿に失敗: {key}: {e}")
    if not tried:
        pic = "（画像つき）" if card and card["image"] else ""
        print(f"[social:予定] {body} {url} {tags}{pic}".replace("\n", " / "))
    return sent or not tried


def social(root, cfg, items, events, now, out=None):
    """1日1回、前日のまとめを投稿する。個別の投稿は、悪用が確認された件の新着と追記だけ。

    out（生成したサイトの場所）を渡すと、そこの共有用画像をリンクカードに付ける。
    同じものを二度投稿しないよう記録を残す。送信に失敗したまとめは、次の実行でもう一度試す。
    """
    logp = os.path.join(root, "social_posted.json")
    posted = json.load(open(logp, encoding="utf-8")) if os.path.exists(logp) else []
    soc = cfg.get("social", {})
    n = 0
    if now.astimezone(JST).hour >= soc.get("daily_hour_jst", 8):
        d = daily_text(cfg, items, now, out)
        if d and d[0] not in posted and _send(*d):
            posted.append(d[0])
            n += 1
    queue = []
    for ev in events:
        it = items.get(ev["cve"])
        if not it or not ev.get("major") or not it["facts"].get("kev"):
            continue
        key = f'{ev["cve"]}#{len(it["timeline"])}'
        if key in posted:
            continue
        queue.append((key, it, post_text(cfg, it, ev)))
    for key, it, (body, url, tags) in queue[:soc.get("max_posts_per_run", 4)]:
        name = f'{it["id"]}.jpg'
        if out and not os.path.exists(os.path.join(out, "og", name)):
            og_image(cfg, out, it)  # 共有用画像は新しい300件ぶんしか作っていないので、無ければここで作る
        _send(key, body, url, tags, _card(out, name, f'{it["summary"]["title"]}（{it["id"]}）', it["summary"]["summary"]))
        posted.append(key)  # 出来事は次の実行に持ち越さないので、失敗しても記録する
        n += 1
    with open(logp, "w", encoding="utf-8") as f:
        json.dump(posted[-2000:], f)
    return n


# ---------- 有料メール通知 ----------

def _match(sub, it):
    f = it["facts"]
    hay = (it["summary"]["title"] + " " + " ".join(
        names.search_text(p) for p in f.get("products") or []) + " " +
        (f.get("kev") or {}).get("product", "")).lower()
    if not any(w.lower() in hay for w in sub.get("watch", [])):
        return False
    score = (f.get("cvss") or {}).get("score") or 0
    return bool(f.get("kev")) or score >= sub.get("min_cvss", 0)


def load_subscribers():
    """購読者の一覧。環境変数 SUBSCRIBERS_JSON（本番）か、手元の subscribers.json（試験）から読む。
    形式: [{"email": "a@example.com", "watch": ["wordpress"], "min_cvss": 7.0}]"""
    raw = os.environ.get("SUBSCRIBERS_JSON")
    if not raw and os.path.exists("subscribers.json"):
        with open("subscribers.json", encoding="utf-8") as f:
            raw = f.read()
    return json.loads(raw or "[]")


def build_mail(cfg, sub, pairs, test=False):
    """1人分のメールを組み立てる。pairs は (記事, 出来事) の並び。該当なしなら None。"""
    base = cfg["site_url"].rstrip("/")
    lines = []
    for it, ev in pairs:
        kind = "追記" if ev["kind"] == "update" else "新着"
        c = it["facts"].get("cvss")
        sev = f' / {sev_ja(c["severity"])} CVSS {c["score"]}' if c else ""
        kev = " / 悪用確認" if it["facts"].get("kev") else ""
        lines.append(f'[{kind}] {it["summary"]["title"]}\n  {it["id"]}{sev}{kev}\n' +
                     "".join(f"  ・{c}\n" for c in ev["changes"]) +
                     f'  {it["summary"]["summary"]}\n  {base}/v/{it["id"]}\n')
    if not lines:
        return None
    head = "これは通知の試験メールです。実際の通知は次の形で届きます。\n\n" if test else ""
    text = (head + "登録した製品（" + "、".join(sub.get("watch", [])) + "）に関する脆弱性のお知らせです。\n\n" +
            "\n".join(lines) + f"\n配信の停止・変更: {base}/alerts\n")
    msg = MIMEText(text, "plain", "utf-8")
    msg["Subject"] = ("【テスト】" if test else "") + f'[{cfg["site_name"]}] 登録製品の脆弱性 {len(lines)}件'
    msg["From"] = os.environ.get("SMTP_FROM") or os.environ.get("SMTP_USER") or "alerts@localhost"
    msg["To"] = sub["email"]
    return msg


def smtp_ready():
    return bool(os.environ.get("SMTP_HOST"))


def send_mail(msg):
    """SMTP_SECURITY: ssl（既定、465番）/ starttls（587番）/ none（手元の試験用サーバー向け）"""
    host, mode = os.environ["SMTP_HOST"], os.environ.get("SMTP_SECURITY", "ssl")
    port = int(os.environ.get("SMTP_PORT") or {"ssl": 465, "starttls": 587, "none": 25}[mode])
    cls = smtplib.SMTP_SSL if mode == "ssl" else smtplib.SMTP
    with cls(host, port, timeout=30) as s:
        if mode == "starttls":
            s.starttls()
        if os.environ.get("SMTP_USER"):
            s.login(os.environ["SMTP_USER"], os.environ["SMTP_PASS"])
        s.send_message(msg)


def alerts(cfg, items, events):
    n = 0
    for sub in load_subscribers():
        pairs = [(items[ev["cve"]], ev) for ev in events
                 if ev["cve"] in items and _match(sub, items[ev["cve"]])]
        msg = build_mail(cfg, sub, pairs)
        if not msg:
            continue
        n += 1
        if not smtp_ready():
            print(f"[alert:予定] {sub['email']} へ {len(pairs)} 件")
            continue
        try:
            send_mail(msg)
            print(f"[alert] {sub['email']} へ {len(pairs)} 件を送信")
        except Exception as e:
            print(f"[warn] メール送信に失敗: {e}")
    return n
