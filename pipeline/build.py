"""保存データから静的サイトを生成する。出力先は public/。"""
import html
import json
import os
import re
import shutil
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from . import aifeed, insights, names, osv, paidapi, sharebar, thumb
from .store import kev_at, public_url, sev_ja

JST = timezone(timedelta(hours=9))
E = html.escape


def dt(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def jst(s, fmt="%Y-%m-%d %H:%M"):
    return dt(s).astimezone(JST).strftime(fmt)


def slug(p):
    s = re.sub(r"[^a-z0-9]+", "-", names.raw_text(p)).strip("-")
    return s or "other"


# 製品別の一覧に出す、種類ごとのアイコン（24x24の線画）。各社のロゴは使わない。
ICONS = {
    "ai": ("AI", '<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="10" y="10" width="4" height="4"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>'),
    "auth": ("認証", '<circle cx="8" cy="15" r="4"/><path d="M10.8 12.2 20 3M17 6l3 3M14 9l2 2"/>'),
    "mail": ("メール", '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>'),
    "browser": ("ブラウザ", '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M6.5 6.5h.01M9.5 6.5h.01"/>'),
    "security": ("セキュリティ製品", '<path d="m12 3 8 3v6c0 4.5-3.4 8-8 9-4.6-1-8-4.5-8-9V6z"/><path d="m9 12 2 2 4-4"/>'),
    "nas": ("ストレージ", '<rect x="5" y="3" width="14" height="18" rx="2"/><path d="M9 8h6M9 12h6M12 17h.01"/>'),
    "network": ("ネットワーク機器", '<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 16.5h.01M11 16.5h.01M12 13V9M8.5 6.5a5 5 0 0 1 7 0"/>'),
    "cloud": ("クラウド・仮想化", '<path d="M7 18a4 4 0 0 1-.5-8A6 6 0 0 1 18 9.5a4.3 4.3 0 0 1-.5 8.5z"/>'),
    "web": ("Web・業務アプリ", '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-5.7-3.8-9S9.5 5.7 12 3z"/>'),
    "db": ("データベース", '<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>'),
    "dev": ("開発・運用ツール", '<path d="m8 7-5 5 5 5M16 7l5 5-5 5M13.5 5l-3 14"/>'),
    "server": ("サーバー", '<rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 7.500h.01M7 16.500h.01"/>'),
    "os": ("OS", '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>'),
    "lib": ("ライブラリ", '<path d="m12 3 9 5-9 5-9-5zM3 12l9 5 9-5M3 16l9 5 9-5"/>'),
    "app": ("ソフトウェア", '<path d="m12 3 8 4.500v9L12 21l-8-4.500v-9z"/><path d="m4 7.5 8 4.5 8-4.500M12 12v9"/>'),
}
# 上から順に試し、最初に合った種類にする（「開発元 製品名」を小文字にして照合）
ICON_RULES = [
    ("ai", r"\bai\b|\bllm|litellm|monai|lightspeed|ollama|langchain"),
    ("auth", r"keycloak|sign-on|\bsso\b|identity|active directory|ldap"),
    ("mail", r"mail|exchange|postfix|outlook|zimbra"),
    ("browser", r"chrome|chromium|firefox|\bedge\b|safari|webkit"),
    ("security", r"checkpoint|check point|forti|palo ?alto|pan-os|sonicwall|sophos|ivanti|firewall|vpn|security|antivirus|defender"),
    ("nas", r"synology|qnap|diskstation|\bnas\b|storage|backup"),
    ("network", r"cisco|juniper|zyxel|tp-link|d-link|netgear|mikrotik|ubiquiti|router|switch|gateway"),
    ("cloud", r"vmware|vcenter|esxi|openshift|kubernetes|docker|cloud|hyper-v|citrix|\bxen"),
    ("web", r"sharepoint|wordpress|drupal|joomla|roller|portal|\bweb|nginx|http server|tomcat|redcap|\bcms\b|confluence"),
    ("db", r"mysql|mariadb|postgres|database|redis|mongodb|\bsql|elasticsearch"),
    ("dev", r"teamcity|jenkins|gitlab|github|\bgit\b|puppet|ansible|virtualenv|jetbrains|visual studio|\bnpm\b|\bpip\b"),
    ("server", r"\bserver\b|jboss|application platform|syslog|ircd"),
    ("os", r"windows|linux|macos|\bios\b|ipados|android|ubuntu|debian|\bos\b"),
    ("lib", r"\blib|axis|openssl|csrf|\bsdk\b|library|log4j"),
]


def icon_kind(text):
    """文字列（開発元と製品名など）から種類を決める。どの規則にも合わなければ app。"""
    key = text.lower()
    return next((k for k, pat in ICON_RULES if re.search(pat, key)), "app")


def prod_icon(p):
    """製品の種類を表すアイコン（インラインSVG）。どの規則にも合わなければ箱の絵にする。"""
    label, body = ICONS[icon_kind(names.raw_text(p))]
    return f'<svg class="pico" viewBox="0 0 24 24" aria-hidden="true"><title>{label}</title>{body}</svg>'


def sev_class(it):
    c = it["facts"].get("cvss")
    return (c["severity"].lower() if c and c.get("severity") else "none")


def chips(it):
    f = it["facts"]
    out = []
    c = f.get("cvss")
    if c:
        out.append(f'<span class="chip sev">{sev_ja(c["severity"])} <b>{c["score"]}</b></span>')
    else:
        out.append('<span class="chip">未評価</span>')
    if f.get("kev"):
        out.append('<span class="chip kev">悪用確認</span>')
        if f["kev"].get("ransomware"):
            out.append('<span class="chip kev">ランサム悪用</span>')
    e = f.get("epss")
    if e and e["score"] >= 0.1:
        out.append(f'<span class="chip">悪用確率 {e["score"] * 100:.0f}%</span>')
    n = sum(1 for t in it["timeline"] if t["kind"] == "update")
    if n:
        out.append(f'<span class="chip upd">追記 {n}回</span>')
    return "".join(out)


def card(it, pre):
    f, s = it["facts"], it["summary"]
    prods = " ".join(names.search_text(p) for p in f.get("products") or [])
    flags = " ".join(filter(None, [
        sev_class(it), "kev" if f.get("kev") else "",
        "upd" if len(it["timeline"]) > 1 else ""]))
    last = it["timeline"][-1]
    note = ""
    if last["kind"] == "update":
        note = f'<p class="note"><b>追記</b> {E(last["changes"][0])}</p>'
    # 対象製品（先頭の1つ）をアイコンつきで出す。カード全体がリンクなので、ここはリンクにしない
    ps = f.get("products") or []
    prod = ""
    if ps:
        more = f'<small>ほか{len(ps) - 1}製品</small>' if len(ps) > 1 else ""
        prod = f'<p class="prod">{prod_icon(ps[0])}<span>{E(ps[0]["vendor"])} {E(ps[0]["product"])}</span>{more}</p>'
    return f'''<article class="card s-{sev_class(it)}" data-flags="{flags}" data-text="{E((it["id"] + " " + s["title"] + " " + prods).lower())}">
<a class="card-link" href="{pre}v/{it["id"]}.html">
<div class="meta"><span class="id">{it["id"]}</span><time datetime="{it["updated"]}">{jst(it["updated"])}</time></div>
{prod}<h2>{E(s["title"])}</h2>
<p class="lead">{E(s["summary"])}</p>
{note}
<div class="chips">{chips(it)}</div>
</a></article>'''


def ad(cfg, slot_key, label="広告"):
    a = cfg.get("ads", {})
    if a.get("adsense_client") and a.get(slot_key):
        return f'''<aside class="ad" aria-label="広告"><ins class="adsbygoogle" style="display:block" data-ad-client="{E(a["adsense_client"])}" data-ad-slot="{E(a[slot_key])}" data-ad-format="auto" data-full-width-responsive="true"></ins><script>(adsbygoogle=window.adsbygoogle||[]).push({{}});</script></aside>'''
    if cfg.get("demo"):
        return f'<aside class="ad placeholder" aria-label="広告">{label}枠（設定すると表示されます）</aside>'
    return ""


def sponsor(cfg, pre):
    sp, pay = cfg.get("sponsor", {}), cfg.get("payments", {})
    if not sp.get("enabled"):
        return ""
    if sp.get("name") and sp.get("url"):
        return f'<aside class="sponsor"><span class="pr">スポンサー</span><a href="{E(sp["url"])}" rel="sponsored noopener">{E(sp["name"])}</a><span>{E(sp.get("text", ""))}</span></aside>'
    if pay.get("sponsor_link"):
        return f'<aside class="sponsor"><span class="pr">スポンサー募集</span><span>この枠に社名とリンクを掲載できます（{E(pay.get("sponsor_price", ""))}）。</span><a href="{pre}support.html">申し込む</a></aside>'
    return ""


def affiliate(cfg, it):
    text = (it["summary"]["title"] + " " + " ".join(
        names.search_text(p) for p in it["facts"].get("products") or [])).lower()
    hits = [a for a in cfg.get("affiliate", [])
            if a.get("url") and any(k.lower() in text for k in a.get("match", []))]
    if not hits:
        hits = [a for a in cfg.get("affiliate", []) if a.get("url") and a.get("default")]
    if not hits:
        return ""
    rows = "".join(
        f'<li><a href="{E(a["url"])}" rel="sponsored nofollow noopener">{E(a["title"])}</a><span>{E(a.get("text", ""))}</span></li>'
        for a in hits[:2])
    return f'<aside class="aff"><span class="pr">PR</span><h3>対策に役立つ製品・サービス</h3><ul>{rows}</ul><p class="fine">このリンクから申し込むと、当サイトに紹介料が入ることがあります。記事の内容は紹介料の影響を受けません。</p></aside>'


def alerts_on(cfg):
    """メール通知を案内・送信するか（config の alerts.enabled。未設定なら出さない）。"""
    return bool(cfg.get("alerts", {}).get("enabled"))


def selling(cfg):
    """有料のもの（メール通知、スポンサー枠、有料API）を1つでも出しているか。
    出しているあいだは、特定商取引法に基づく表記のページを作り、フッターからリンクする。"""
    return alerts_on(cfg) or bool(cfg.get("sponsor", {}).get("enabled")) or paidapi.enabled(cfg)


def legal_page(cfg):
    """特定商取引法に基づく表記。事業者の情報は config の legal、価格などは出しているものから作る。
    所在地と電話番号は、空なら「請求があれば遅滞なく開示します」と書く（同法11条ただし書による省略）。"""
    lg, pay = cfg.get("legal") or {}, cfg.get("payments") or {}
    ask = "請求をいただければ、遅滞なく開示します。下のメールアドレスへご連絡ください。"
    price, method, when, deliver, cancel, env = [], [], [], [], [], []
    if paidapi.enabled(cfg):
        t = paidapi.terms(cfg)
        price.append(f'エージェント向けのAPI: 1回の取得につき {t["price"]} {t["currency"]}')
        method.append(f'エージェント向けのAPI: {t["chain"]} 上の {t["currency"]}（ステーブルコイン）。x402 の手順で、取得のたびに支払います')
        when.append("エージェント向けのAPI: 取得のたびに、その場で支払いが確定します")
        deliver.append("エージェント向けのAPI: 支払いの確定後、ただちに応答としてデータを返します")
        cancel.append("エージェント向けのAPI: データという性質上、提供後の返金やキャンセルはできません。誤った指定や、掲載していない番号・製品への要求には、支払いを求めません。"
                      "支払いが確定したのにデータを受け取れなかった場合は、取引の記録（トランザクションの番号）を添えて下のメールアドレスへご連絡ください。確認のうえ返金します")
        env.append("エージェント向けのAPI: x402（バージョン2）に対応したプログラムと、支払いに使うウォレットが必要です")
    if alerts_on(cfg):
        price.append(f'メール通知: {pay.get("alert_price", "")}')
        method.append("メール通知: クレジットカード")
        when.append("メール通知: 申し込み時。以降は毎月同じ日に決済します")
        deliver.append("メール通知: 決済の完了後、すぐに利用できます")
        cancel.append("メール通知: いつでも解約できます。解約後は、次回の決済日以降の請求は発生しません。支払い済みの料金は返金しません")
    if cfg.get("sponsor", {}).get("enabled"):
        price.append(f'スポンサー枠: {pay.get("sponsor_price", "")}')
        method.append("スポンサー枠: クレジットカード")
        when.append("スポンサー枠: 申し込み時。以降は毎月同じ日に決済します")
        deliver.append("スポンサー枠: 決済の完了後、次の更新（1時間以内）から掲載します")
        cancel.append("スポンサー枠: いつでも解約できます。解約後は、次回の決済日以降の請求は発生しません。支払い済みの料金は返金しません")

    def cell(xs):
        return "<br>".join(E(x) for x in xs)
    rows = [("販売事業者", E(lg.get("seller", ""))),
            ("運営責任者", E(lg.get("manager") or lg.get("seller", ""))),
            ("所在地", E(lg.get("address") or ask)),
            ("電話番号", E(lg.get("phone") or ask)),
            ("メールアドレス", E(lg.get("email", ""))),
            ("販売価格", cell(price)),
            ("代金以外に必要な費用", "インターネットの通信にかかる費用は、お客様の負担です。"),
            ("支払方法", cell(method)), ("支払時期", cell(when)), ("提供時期", cell(deliver)),
            ("返金・キャンセル", cell(cancel))]
    if env:
        rows.append(("動作環境", cell(env)))
    return ('<h1>特定商取引法に基づく表記</h1>\n<div class="scroll"><table>'
            + "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in rows) + "</table></div>")


def privacy_page(cfg):
    """プライバシーポリシー。書くのは、実際に動いているものだけ（有料API、メール通知、広告は、出しているときだけ項目が入る）。
    仕組みを変えたとき（保存するものを増やす、計測や広告を足すなど）は、ここも直す。"""
    lg = cfg.get("legal") or {}
    base = cfg["site_url"].rstrip("/")
    parts = [f'''<h1>プライバシーポリシー</h1>
<p>{E(cfg["site_name"])}（{E(base)}）が、利用者の情報をどう扱うかを説明します。このサイトには会員登録もログインもなく、氏名やメールアドレスなどの個人情報を入力する場所はありません。</p>
<h2>閲覧の記録</h2>
<ul class="bullets">
<li>サイトの配信には Cloudflare を使っています。配信の過程で、IPアドレスやブラウザの種類などの接続の情報を Cloudflare が受け取り、同社の方針に従って処理します。</li>
<li>閲覧数の把握には Cloudflare Web Analytics を使っています。Cookie を使わず、利用者を個別に追跡しない方式で、運営者が見られるのは、ページごとの閲覧数や参照元などの集計だけです。</li>
<li>運営者は、これらの情報を個人の特定に使いません。</li>
</ul>
<h2>ブラウザに保存するもの</h2>
<p>「自分の製品」に登録した名前は、お使いのブラウザの中（localStorage）にだけ保存します。サーバーには送らず、ブラウザのデータを消すと登録も消えます。このサイト自身は Cookie を使いません。</p>
<h2>名前で絞ったRSS（/feed）</h2>
<p>登録した製品名はURLに含まれてサーバーに届きます。応答を作るためだけに使い、記録として保存しません（同じ条件の応答を、15分間だけ作り置きします）。</p>
<h2>AI向けの窓口（MCP サーバー /mcp、llms.txt、api/ のファイル）</h2>
<ul class="bullets">
<li>MCP サーバーは認証なしで使えます。受け取るのは、AIの道具が送る検索の名前、CVE番号、絞り込みの条件だけで、応答を作るためだけに使い、保存しません。</li>
<li>利用者とAIの会話の内容、利用者のファイル、利用者のアカウントの情報は受け取りません。</li>
<li>返すのは、このサイトに掲載している公開の脆弱性情報だけです。</li>
</ul>''']
    if paidapi.enabled(cfg):
        t = paidapi.terms(cfg)
        host = t["facilitator"].split("//")[-1].split("/")[0]
        who = "Coinbase Developer Platform" if host.endswith("cdp.coinbase.com") else host
        deps_on = osv.enabled(cfg)
        kept = ("支払いが確定した呼び出しについて、日時、呼ばれた窓口、指定の内容（製品名とバージョン、検索の名前、CVE番号など"
                + ("。依存ファイルの照合では、ファイルの種類と調べた依存の数だけで、ファイルの中身は記録しません" if deps_on else "") + "）、"
                "支払いに使われたウォレットのアドレス、取引の番号、クライアントが名乗る名前（User-Agent）を記録します。"
                "どの窓口がどう使われているかを知り、サービスを直すためだけに使い、1年で消します。IPアドレスは記録しません。"
                "支払いに至らなかった要求は記録しません。" if cfg["x402"].get("log_calls")
                else "検索の内容や支払いの情報を、サイトの側で保存しません。")
        deps_item = ("\n<li>依存ファイルの照合（/api/v1/deps）に送られた依存ファイル（package-lock.json など）や「名前@版」の並びは、照合の結果を返すためだけにその場で読み、保存しません。"
                     "照合に使う範囲のデータ（GitHub Advisory Database など）はサイトの側に置いてあり、送られたファイルを外部へ送ることもありません。</li>" if deps_on else "")
        parts.append(f'''<h2>エージェント向けの有料API（/api/v1）</h2>
<ul class="bullets">
<li>支払いは {E(t["chain"])} 上の {E(t["currency"])} で行われます。支払いに使われたウォレットのアドレスと取引の内容は、ブロックチェーンの性質上、誰でも見られる形で記録されます。</li>
<li>支払いの検証と確定は、外部の事業者（{E(who)}）に任せています。そのために、支払いの署名と条件を同社へ送ります。</li>
<li>運営者は、利用者の秘密鍵を受け取りません。{kept}</li>{deps_item}
</ul>''')
    if alerts_on(cfg):
        parts.append('''<h2>メール通知</h2>
<p>申し込みのときに受け取るメールアドレスと製品名は、通知を送るためだけに使います。決済は Stripe が行い、クレジットカードの情報は運営者に届きません。</p>''')
    if cfg.get("ads", {}).get("adsense_client"):
        parts.append('''<h2>広告</h2>
<p>広告の配信に Google AdSense を使っています。Google などの第三者の配信事業者が、Cookie を使って、利用者の過去の閲覧に基づく広告を出すことがあります。Google の広告設定のページで、この広告を無効にできます。</p>''')
    contact = (f'<p>このページの内容についての問い合わせは、{E(lg.get("seller") or cfg["site_name"])}（<a href="mailto:{E(lg["email"])}">{E(lg["email"])}</a>）へお願いします。</p>'
               if lg.get("email") else "")
    parts.append(f'''<h2>第三者への提供</h2>
<p>運営者は、利用者の情報を販売しません。上に書いた事業者による処理を除き、法令に基づく場合のほかは第三者に提供しません。</p>
<h2>外部のサイト</h2>
<p>記事からリンクしている外部のサイト（NVD、CISA、JVN、開発元の案内など）での情報の扱いは、それぞれのサイトの方針によります。</p>
<h2>変更と問い合わせ</h2>
<p>仕組みを変えたときは、このページを書き換えます。</p>
{contact}
<h2 lang="en">English summary</h2>
<p lang="en">This site has no accounts and does not ask for personal information. The MCP server ({E(base)}/mcp) requires no authentication and receives only the tool arguments (search names, CVE ids and filters); they are used to build the response and are not stored. It does not receive conversation content, files or account data, and it returns only public vulnerability information. The site is served through Cloudflare, which processes connection data such as IP addresses, and uses Cloudflare Web Analytics, which is cookieless and reports only aggregate counts. We do not sell or share user data.</p>''')
    return "\n".join(parts)


def alert_cta(cfg, pre, product=None):
    if not alerts_on(cfg):
        return ""
    pay = cfg.get("payments", {})
    target = f"{E(product)} の" if product else "使っている製品の"
    return f'''<aside class="cta"><h3>{target}脆弱性だけを、メールで受け取る</h3>
<p>製品名を登録すると、新着と追記を1時間以内にお知らせします。{E(pay.get("alert_price", ""))}</p>
<a class="btn" href="{pre}alerts.html">通知を申し込む</a></aside>'''


def crumbs_ld(cfg, trail):
    """パンくずの構造化データ（検索結果に階層を出す）。trail は (表示名, サイト内のパス) の並びで、画面のパンくずと同じ順にする"""
    return '<script type="application/ld+json">' + json.dumps({
        "@context": "https://schema.org", "@type": "BreadcrumbList",
        "itemListElement": [{"@type": "ListItem", "position": n, "name": name, "item": public_url(cfg, path)}
                            for n, (name, path) in enumerate(trail, 1)]}, ensure_ascii=False) + "</script>"


def page(cfg, pre, title, body, desc="", canonical="", og="", jsonld="", extra_head=""):
    name = cfg["site_name"]
    # トップは検索結果で内容が伝わるよう、サイト名に見出しを添える
    full = f"{title} | {name}" if title != name else " | ".join(filter(None, [name, cfg.get("headline")]))
    og_type = "article" if canonical.startswith("v/") else "website"
    url = public_url(cfg, canonical)
    ads = cfg.get("ads", {}).get("adsense_client")
    adsense = f'<script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client={E(ads)}" crossorigin="anonymous"></script>' if ads else ""
    ogimg = f'<meta property="og:image" content="{cfg["site_url"].rstrip("/")}/{og}"><meta name="twitter:card" content="summary_large_image">' if og else '<meta name="twitter:card" content="summary">'
    gsv = cfg.get("google_site_verification")  # Search Console の所有権確認用
    verify = f'<meta name="google-site-verification" content="{E(gsv)}">' if gsv else ""
    nav_alerts = f'<a href="{pre}alerts.html">メール通知</a>' if alerts_on(cfg) else ""
    demo = '<div class="demo">サンプルデータで表示しています。製品名とCVE番号は架空のものです。</div>' if cfg.get("demo") else ""
    return f'''<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="max-image-preview:large">{verify}
<title>{E(full)}</title>
<meta name="description" content="{E(desc[:150])}">
<link rel="canonical" href="{E(url)}">
<meta property="og:title" content="{E(title)}"><meta property="og:description" content="{E(desc[:150])}">
<meta property="og:type" content="{og_type}"><meta property="og:url" content="{E(url)}"><meta property="og:site_name" content="{E(name)}">
{ogimg}
<link rel="icon" href="{pre}static/icon.svg" type="image/svg+xml"><link rel="icon" href="{pre}static/icon-192.png" type="image/png" sizes="192x192">
<link rel="apple-touch-icon" href="{pre}static/apple-touch-icon.png">
<link rel="alternate" type="application/rss+xml" title="{E(name)}" href="{pre}feed.xml">
<link rel="alternate" type="text/plain" title="AI向けの案内（llms.txt）" href="{pre}llms.txt">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@500;600&family=IBM+Plex+Sans+JP:wght@400;500;700&display=swap" rel="stylesheet">
<link rel="stylesheet" href="{pre}static/style.css">
{extra_head}{jsonld}{adsense}
</head>
<body>
{demo}
<header class="top"><div class="wrap">
<a class="brand" href="{pre}index.html"><img class="logo" src="{pre}static/icon.svg" alt="" width="28" height="28">{E(name)}</a>
<nav><a href="{pre}index.html">新着</a><a href="{pre}products.html">製品別</a><a href="{pre}my.html">自分の製品</a><a href="{pre}search.html">検索</a><a href="{pre}insights.html">分析</a><a href="{pre}ai.html">AIで使う</a>{nav_alerts}<a href="{pre}about.html">編集方針</a></nav>
</div></header>
<main class="wrap">
{body}
</main>
<footer class="foot"><div class="wrap">
<p>{E(cfg.get("tagline", ""))}</p>
<p><a href="{pre}about.html">編集方針と出典</a>{f'<a href="{pre}support.html">スポンサー</a>' if cfg.get("sponsor", {}).get("enabled") else ""}{f'<a href="{pre}tokushoho.html">特定商取引法に基づく表記</a>' if selling(cfg) else ""}<a href="{pre}privacy.html">プライバシーポリシー</a><a href="{pre}feed.xml">RSS</a><a href="{pre}llms.txt">llms.txt</a></p>
<p class="fine">要約は公開情報をもとに自動生成しています。対応の判断は必ず出典の原文で確認してください。</p>
</div></footer>
<script src="{pre}static/app.js" defer></script>
</body>
</html>'''


def list_block(items, pre, cfg, with_filters=True):
    filt = f'''<div class="tools">
<div class="filters" role="group" aria-label="絞り込み">
<button type="button" class="on" data-f="">すべて</button>
<button type="button" data-f="critical">緊急</button>
<button type="button" data-f="kev">悪用確認</button>
<button type="button" data-f="upd">追記あり</button>
<button type="button" data-f="my" hidden>自分の製品</button>
</div>
<input id="q" class="qbox" type="search" placeholder="この一覧を製品名やCVE番号で絞り込む" aria-label="この一覧を製品名やCVE番号で絞り込む">
<a id="qall" class="qall" href="{pre}search.html">サイト全体から探す</a>
</div>''' if with_filters else ""
    cards = []
    for i, it in enumerate(items):
        cards.append(card(it, pre))
        if i == 3:
            cards.append(ad(cfg, "slot_list"))
    empty = f'<p id="empty" hidden>この一覧には、条件に合う記事がありません。絞り込みを解除するか、<a href="{pre}search.html">サイト全体から探して</a>ください。</p>'
    return f'{filt}<div class="list" id="list">{"".join(cards)}</div>{empty}'


def item_page(cfg, it):
    pre = "../"
    f, s = it["facts"], it["summary"]
    c, kev, e, jv = f.get("cvss"), f.get("kev"), f.get("epss"), f.get("jvn")
    url = public_url(cfg, f'v/{it["id"]}.html')
    rows = []
    if c:
        rows.append(("深刻度（CVSS v" + c["version"] + "）", f'{sev_ja(c["severity"])} {c["score"]}<br><code>{E(c["vector"])}</code>'))
    else:
        rows.append(("深刻度", "まだ評価されていません"))
    if kev:
        rows.append(("実際の攻撃での悪用", f'確認済み（CISA KEV、{E(kev["added"])} 追加）' + (f'<br>米政府機関の対応期限 {E(kev["due"])}' if kev.get("due") else "")))
    else:
        rows.append(("実際の攻撃での悪用", "CISA KEVには未掲載"))
    if e:
        rows.append(("30日以内に悪用される確率（EPSS）", f'{e["score"] * 100:.1f}%（全体の上位 {max(0.1, (1 - e["percentile"]) * 100):.1f}%）'))
    if f.get("cwe"):
        rows.append(("問題の種類", E("、".join(f["cwe"]))))
    if f.get("published"):
        rows.append(("CVE公開日", E(f["published"][:10])))
    table = "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in rows)

    tl = "".join(
        f'<li class="{t["kind"]}"><time datetime="{t["at"]}">{jst(t["at"])}</time><div>{"".join("<p>" + E(x) + "</p>" for x in t["changes"])}</div></li>'
        for t in reversed(it["timeline"]))

    has_page = cfg.get("_prod")  # 製品ページを作る製品。数を絞ったときは、無い製品をリンクにしない
    prods = "".join(
        f'<a class="tag" href="{pre}p/{slug(p)}.html">{E(p["product"])}</a>'
        if has_page is None or slug(p) in has_page else f'<span class="tag">{E(p["product"])}</span>'
        for p in f.get("products") or [])
    srcs = [f'<li><a href="https://nvd.nist.gov/vuln/detail/{it["id"]}" rel="noopener">NVD: {it["id"]}</a></li>']
    if jv:
        if cfg.get("_jvn_up", True):
            srcs.append(f'<li><a href="{E(jv["url"])}" rel="noopener">JVN iPedia: {E(jv["id"])}</a></li>')
        else:  # JVN iPedia が止まっている間は、開けないページへのリンクにしない
            srcs.append(f'<li>JVN iPedia: {E(jv["id"])}（JVN iPedia がサービス停止中のため、いまはページを開けません）</li>')
    if kev:
        srcs.append('<li><a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" rel="noopener">CISA 悪用が確認された脆弱性の一覧（KEV）</a></li>')
    for u in (f.get("refs") or [])[:8]:
        srcs.append(f'<li><a href="{E(u)}" rel="noopener nofollow">{E(u)}</a></li>')

    share_text = quote(f'{s["title"]}（{it["id"]}）')
    share = f'''<div class="share" aria-label="共有">
<a href="https://twitter.com/intent/tweet?text={share_text}&url={quote(url, safe="")}" rel="noopener">Xで共有</a>
<a href="https://b.hatena.ne.jp/entry/panel/?url={quote(url, safe="")}" rel="noopener">はてなブックマーク</a>
<a href="https://social-plugins.line.me/lineit/share?url={quote(url, safe="")}" rel="noopener">LINEで送る</a>
<button type="button" id="copy" data-url="{E(url)}">リンクをコピー</button>
</div>'''
    first_prod = (f.get("products") or [{}])[0].get("product")
    ai_note = "AIが出典から要約し、数値を機械照合しています。" if s.get("ai") else "定型文による自動要約です。"
    orig = f'<details><summary>公式の説明（英語の原文）</summary><p lang="en">{E(f["desc_en"])}</p></details>' if f.get("desc_en") else ""
    ld = {
        "@context": "https://schema.org", "@type": "TechArticle", "headline": s["title"],
        "datePublished": it["first_seen"], "dateModified": it["updated"], "inLanguage": "ja",
        "mainEntityOfPage": url, "description": s["summary"],
        "author": {"@type": "Organization", "name": cfg["site_name"]},
        "publisher": {"@type": "Organization", "name": cfg["site_name"],
                      "logo": {"@type": "ImageObject", "url": f'{cfg["site_url"].rstrip("/")}/static/icon-192.png'}}}
    if it["id"] in cfg.get("_og", ()):
        ld["image"] = [f'{cfg["site_url"].rstrip("/")}/og/{it["id"]}.jpg']
    jsonld = '<script type="application/ld+json">' + json.dumps(ld, ensure_ascii=False) + "</script>"
    seen_day = jst(it["first_seen"], "%Y-%m-%d")
    jsonld += crumbs_ld(cfg, [("新着", ""), (day_ja(seen_day), f"d/{seen_day}.html"), (it["id"], f'v/{it["id"]}.html')])
    n_upd = sum(1 for t in it["timeline"] if t["kind"] == "update")
    body = f'''<article class="detail s-{sev_class(it)}">
<p class="crumbs"><a href="{pre}index.html">新着</a> / <a href="{pre}d/{jst(it["first_seen"], "%Y-%m-%d")}.html">{day_ja(jst(it["first_seen"], "%Y-%m-%d"))}</a> / <span class="id">{it["id"]}</span></p>
<h1>{E(s["title"])}</h1>
<div class="chips">{chips(it)}</div>
<p class="times">掲載 <time datetime="{it["first_seen"]}">{jst(it["first_seen"])}</time>{f' ・ 最終追記 <time datetime="{it["updated"]}">{jst(it["updated"])}</time>' if n_upd else ''}</p>
{share}
<section class="points">
<div><h2>何が問題か</h2><p>{E(s["summary"])}</p></div>
<div><h2>悪用されると</h2><p>{E(s["impact"])}</p></div>
<div><h2>取るべき対応</h2><p>{E(s["action"])}</p></div>
</section>
<p class="fine">{ai_note}</p>
<section><h2>更新履歴</h2><ol class="timeline">{tl}</ol></section>
{alert_cta(cfg, pre, first_prod)}
<section><h2>指標</h2><div class="scroll"><table>{table}</table></div></section>
{f'<section><h2>対象製品</h2><div class="tags">{prods}</div></section>' if prods else ''}
{affiliate(cfg, it)}
<section><h2>出典</h2><ul class="src">{"".join(srcs)}</ul>{orig}</section>
{ad(cfg, "slot_article")}
{sponsor(cfg, pre)}
</article>'''
    og = f'og/{it["id"]}.jpg' if it["id"] in cfg.get("_og", ()) else ""
    return page(cfg, pre, f'{s["title"]}（{it["id"]}）', body, s["summary"], f'v/{it["id"]}.html', og, jsonld)


def rss(cfg, items, title, self_path):
    base = cfg["site_url"].rstrip("/")
    ents = []
    for it in items[:50]:
        last = it["timeline"][-1]
        pref = "【追記】" if last["kind"] == "update" else ""
        desc = it["summary"]["summary"] + (" 追記: " + " ".join(last["changes"]) if pref else "")
        pub = dt(it["updated"]).strftime("%a, %d %b %Y %H:%M:%S +0000")
        ents.append(f'<item><title>{E(pref + it["summary"]["title"])}（{it["id"]}）</title><link>{base}/v/{it["id"]}</link><guid isPermaLink="false">{it["id"]}-{len(it["timeline"])}</guid><pubDate>{pub}</pubDate><description>{E(desc)}</description></item>')
    return f'<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"><channel><title>{E(title)}</title><link>{base}/</link><description>{E(cfg.get("tagline", ""))}</description><language>ja</language><atom:link href="{base}/{self_path}" rel="self" type="application/rss+xml"/>{"".join(ents)}</channel></rss>'


def slide_name(it):
    """スライドに大きく出す (開発元, 名前)。何の製品か分からない件は None。"""
    f = it["facts"]
    kev, ps = f.get("kev") or {}, f.get("products") or []
    if ps:
        return ps[0]["vendor"], ps[0]["product"]
    if kev.get("product"):
        return kev.get("vendor", ""), kev["product"]
    if it["summary"].get("ai") or f.get("jvn"):  # 製品情報は無いが、中身のある見出しがある
        return "", it["summary"]["title"]
    return None


def featured(ordered, n):
    """スライドに出す件。悪用確認済みか緊急（CVSS 9.0以上）のものを新しい順に n 件。
    3件に満たないときは、残りの新しい件で3件まで埋める。製品が分からない件は出さない。"""
    def hot(it):
        f = it["facts"]
        return bool(f.get("kev")) or ((f.get("cvss") or {}).get("score") or 0) >= 9.0
    pick, seen = [], set()
    # 悪用確認・緊急の件を先に選び、足りなければ残りで3件まで埋める。
    # 同じ製品が続くと同じ絵が並ぶので、製品ごとに1件だけにする。
    for want, limit in ((True, n), (False, min(n, 3))):
        for it in ordered:
            nm = slide_name(it)
            if len(pick) >= limit:
                break
            if nm and nm not in seen and hot(it) == want:
                seen.add(nm)
                pick.append(it)
    return pick[:n]


def thumb_args(cfg, it):
    """記事1件ぶんの、サムネイル風画像の材料。"""
    f = it["facts"]
    c, kev = f.get("cvss"), f.get("kev") or {}
    # 何の製品か分からない件は、CVE番号を大きく出す（「対象製品 の脆弱性」とは書かない）
    vendor, name = slide_name(it) or ("", it["id"])
    ps = f.get("products") or []
    kind = icon_kind(names.raw_text(ps[0]) if ps else f"{vendor} {name}")
    return dict(sev=sev_class(it), kind=kind, cve=it["id"],
                badge=f'{sev_ja(c["severity"])} {c["score"]}' if c else "",
                exploited=bool(kev), vendor=vendor, name=name, site=cfg["site_name"])


def og_image(cfg, out, it):
    """共有用の画像（16:9、1280x720）。検索やSNSで記事の絵として使われる。作れたら True。"""
    return thumb.hero_image(os.path.join(out, "og", f'{it["id"]}.jpg'), "tall", **thumb_args(cfg, it))


def slides(cfg, out, ordered):
    """トップのスライド。画像を作れた件だけ並べる（Pillowやフォントが無ければ出さない）。"""
    n = cfg.get("hero", {}).get("count", 5)
    if n <= 0:
        return ""
    cells = []
    for it in featured(ordered, n):
        # スマホ向けの16:9は記事の共有用画像と同じもの。パソコン向けの横長だけここで作る
        if it["id"] not in cfg["_og"] and og_image(cfg, out, it):
            cfg["_og"].add(it["id"])
        if it["id"] not in cfg["_og"] or not thumb.hero_image(
                os.path.join(out, "hero", f'{it["id"]}.jpg'), "wide", **thumb_args(cfg, it)):
            continue
        a = thumb_args(cfg, it)
        badge, kev = a["badge"], a["exploited"]
        alt = " ".join(filter(None, [badge, "悪用確認" if kev else "", it["summary"]["title"], it["id"]]))
        lazy = ' loading="lazy"' if cells else ' fetchpriority="high"'
        (ww, wh), (tw, th) = thumb.SIZES["wide"], thumb.SIZES["tall"]
        cells.append(f'<a class="slide" href="v/{it["id"]}.html"><picture>'
                     f'<source media="(min-width: 720px)" srcset="hero/{it["id"]}.jpg" width="{ww}" height="{wh}">'
                     f'<img src="og/{it["id"]}.jpg" width="{tw}" height="{th}" alt="{E(alt)}"{lazy}></picture></a>')
    if not cells:
        return ""
    return f'''<section class="slides" aria-roledescription="carousel" aria-label="注目の脆弱性">
<div class="slides-track" id="slides" tabindex="0">{"".join(cells)}</div>
<div class="slides-nav" id="slides-nav" hidden><button type="button" data-d="-1" aria-label="前のスライド">‹</button><span class="dots"></span><button type="button" data-d="1" aria-label="次のスライド">›</button></div>
</section>'''


def deps_credit(cfg):
    """編集方針のページに入れる、依存ファイルの照合の出典（CC-BY 4.0 の表記）。無効なら空。"""
    if not osv.enabled(cfg):
        return ""
    return ('<p>有料APIの依存ファイルの照合（<a href="ai.html#deps">AIで使う</a>）で使うパッケージごとの影響範囲は、'
            '<a href="https://github.com/github/advisory-database" rel="noopener">GitHub Advisory Database</a> と '
            '<a href="https://github.com/pypa/advisory-database" rel="noopener">PyPI Advisory Database</a>（どちらも CC-BY 4.0）を、'
            '<a href="https://osv.dev/" rel="noopener">OSV</a> の一括データから取り込んでいます。照合の対象は、上の情報源で掲載した件だけです。</p>')


def ai_page(base, cfg):
    """「AIで使う」ページ。利用者がAIに渡す依頼文と、データの場所を案内する。"""
    paid = ""
    if paidapi.enabled(cfg):  # 有料API（x402）を出しているときだけ案内する
        t = paidapi.terms(cfg)
        deps_li = deps_fine = ""
        if osv.enabled(cfg):  # 依存ファイルの照合（/api/v1/deps）
            deps_li = f'''
<li id="deps"><b>依存ファイルの照合</b> <code>curl --data-binary @package-lock.json "{base}/api/v1/deps?file=package-lock.json"</code> … ロックファイルを送ると、インストールされている版が影響範囲に入る依存だけを、CVE番号、CVSS、悪用確認の有無、当たった範囲、修正された版つきで返します。範囲から判断できない件は「要確認」として分けます。読めるのは package-lock.json、pnpm-lock.yaml、yarn.lock、requirements.txt（<code>==</code> で固定した行）、Pipfile.lock、poetry.lock、uv.lock、composer.lock。「名前@版」の並び（<code>?ecosystem=npm&amp;pkg=vite@7.3.6</code>）でも調べられます。どの依存にも掲載中の件が無ければ無料です。送られたファイルは保存しません</li>'''
            deps_fine = '''
<p class="fine">依存ファイルの照合に使う影響範囲は、GitHub Advisory Database と PyPI Advisory Database（どちらも CC-BY 4.0、<a href="https://osv.dev/" rel="noopener">OSV</a> 経由）から取り、数時間ごとに更新します。対象は npm、PyPI、Packagist のパッケージのうち、このサイトに載せている件だけなので、「該当なし」は「安全」を意味しません。npm audit、pip-audit、composer audit などと併用してください。</p>'''
        paid = f'''
<h2>エージェント向けのAPI（有料、x402）</h2>
<p>AIエージェントが、登録もAPIキーも無しに、1回ごとに支払って使えるAPIです。支払いは <a href="https://www.x402.org/" rel="noopener">x402</a>（HTTP 402 を使う、AIエージェント向けの支払いの仕組み）で、1回の取得につき {E(t["price"])} {E(t["currency"])}（{E(t["chain"])}）。上の無料のデータは、これまでどおり使えます。</p>
<ul class="bullets">{deps_li}
<li><b>バージョン照合</b> <code>{base}/api/v1/check?pkg=nginx@1.24.0,openssl@3.0.1</code> … 製品名と版を渡すと、NVD の「影響するバージョンの範囲」と照合して、該当・非該当・判定できない、のどれかを返します。該当した範囲と、修正された版も付きます。1回で20組まで。この範囲は、無料のデータには入っていません</li>
<li><b>変化の取得</b> <code>{base}/api/v1/changes?since=日時</code> … その日時より後に追加・変更された件（新着、悪用の確認、スコアの変更）を返します。変化が無ければ無料です</li>
<li><b>検索</b> <code>{base}/api/v1/search?q=nginx,postgresql</code> … 名前のどれかに関係しそうな件。<code>&amp;min=9</code>、<code>&amp;only=kev</code>、<code>&amp;limit=10</code> で絞れます</li>
<li><b>1件の記録</b> <code>{base}/api/v1/cve/CVE番号</code></li>
<li><code>{base}/api/v1</code> … 使い方と支払いの条件（無料）</li>
</ul>
<p class="fine">バージョン照合の対象は、このサイトに載せている件（CVSS 7.0以上、または悪用確認済み）だけです。「非該当」は「安全」を意味しません。NVD の分析が済んでいない件は「判定できない」と返します。</p>{deps_fine}
<p class="fine">支払いが確定したときだけデータを返します。掲載していない番号や製品、誤った指定には、支払いを求めずにエラーを返します。提供後の返金はできません（<a href="tokushoho.html">特定商取引法に基づく表記</a>）。</p>'''
    mcp = ""
    if paidapi.enabled(cfg):  # MCP サーバー（functions/mcp.js）は有料APIと同じ索引を読むので、それがあるときだけ案内する
        mcp = f'''
<h2 id="mcp">MCP サーバー（無料）</h2>
<p>MCP（AIの道具に外部のデータをつなぐ仕組み）に対応した Claude、Cursor などから、このサイトのデータを直接調べられます。無料で、登録もログインも要りません。</p>
<ul class="bullets">
<li>接続先: <code>{base}/mcp</code>（Streamable HTTP、認証なし）</li>
<li>Claude（Web、デスクトップ）: 設定の「コネクタ」で「カスタムコネクタを追加」を選び、上のURLを入れます</li>
<li>Claude Code: <code>claude mcp add --transport http zeijaku {base}/mcp</code></li>
<li>Cursor など: MCP サーバーの設定に、種類を HTTP として上のURLを登録します</li>
</ul>
<p>使える道具は2つで、どちらも読むだけです。</p>
<ul class="bullets">
<li><code>search_vulnerabilities</code> … 製品、開発元、ライブラリの名前で探します（<code>query</code>。カンマ区切りで複数、省くと新しい順）。<code>min_cvss</code>（CVSSの下限）、<code>exploited_only</code>（悪用確認済みだけ）、<code>limit</code>（1〜25件、既定10件）で絞れます</li>
<li><code>get_vulnerability</code> … CVE番号（<code>cve_id</code>）で1件を返します。掲載していない番号には「掲載なし」と答えます</li>
</ul>
<p>頼み方の例: 「nginx と PostgreSQL に、悪用が確認されている脆弱性はある？」「CVE-2026-0001 の深刻度と対応を教えて」「この1週間に出た、CVSS 9 以上の脆弱性を挙げて」</p>
<p class="fine">返すのは、CVSS、EPSS、悪用確認の有無、製品名、公式の説明（英語の原文）、日本語の要約、出典へのリンクです。名前の部分一致で探すので、関係のない件が混ざることがあります。受け取った検索の内容は保存しません（<a href="privacy.html">プライバシーポリシー</a>）。</p>
<div lang="en">
<h3>MCP server (English)</h3>
<p>Endpoint: <code>{base}/mcp</code> (Streamable HTTP, no authentication, free). In Claude, open Settings, Connectors, Add custom connector, and enter the URL. In Claude Code, run <code>claude mcp add --transport http zeijaku {base}/mcp</code>.</p>
<ul class="bullets">
<li><code>search_vulnerabilities</code>: search by product, vendor or library name (<code>query</code>, comma-separated; omit it to list the newest). Optional <code>min_cvss</code>, <code>exploited_only</code> and <code>limit</code> (1-25, default 10).</li>
<li><code>get_vulnerability</code>: look up one item by CVE id (<code>cve_id</code>).</li>
</ul>
<p>Both tools are read-only and return public data: CVSS, EPSS, CISA KEV status, product names, the official English description, a Japanese summary and links to primary sources. Coverage is limited to CVEs with CVSS 7.0+ or confirmed exploitation, so no hit does not mean no vulnerability. Example prompts: "Are there actively exploited vulnerabilities in nginx or PostgreSQL?", "Summarize CVE-2026-0001 and what to do about it", "List this week's vulnerabilities with CVSS 9 or higher".</p>
</div>'''
    ask = (f"{base}/llms.txt を読み、そこに書かれた手順に従って、このプロジェクトに関係する脆弱性があるか調べてください。"
           "依存関係のファイル、Dockerfile、使っているミドルウェアを対象にします。"
           "該当しそうな件は、CVE番号、深刻度、悪用確認の有無、該当すると考えた根拠、取るべき対応を表にまとめてください。"
           "判断できない件は「要確認」としてください。")
    rule = (f"依存関係を追加・更新するときは、{base}/llms.txt の手順で、"
            "その製品やライブラリに悪用確認済みまたは深刻度の高い脆弱性が出ていないか確認する。")
    chat = (f"{base}/api/recent.md を読んで、次の製品やライブラリに関係する脆弱性があれば教えてください。"
            "該当する件は、CVE番号、深刻度、取るべき対応をまとめてください。\n\n（ここに、使っている製品名とバージョンを書く）")

    def box(i, text, label):
        return (f'<div class="prompt"><pre id="ask{i}">{E(text)}</pre>'
                f'<button type="button" data-copy="ask{i}">{label}</button></div>')
    return f'''<h1>AIに読ませて、自分のプロジェクトを調べる</h1>
<p>このサイトのデータは、AIが読みやすい形でも公開しています。AIコーディングの道具に依頼文を渡すと、プロジェクトの依存関係や構成と照らし合わせて、関係のありそうな脆弱性を挙げてくれます。無料で、登録は要りません。</p>
<h2>1. プロジェクトを調べさせる</h2>
<p>Claude Code、Cursor、Codex、GitHub Copilot など、プロジェクトのファイルを読めるAIに、次の文をそのまま渡します。</p>
{box(1, ask, "依頼文をコピー")}
<h2>2. 依存関係を変えるたびに確認させる</h2>
<p>プロジェクトの指示ファイル（CLAUDE.md、AGENTS.md、.cursor/rules など）に次の1行を足しておくと、依存関係を触るときにAIが自分から確認します。</p>
{box(2, rule, "この1行をコピー")}
<h2>3. チャットのAIで調べる</h2>
<p>ChatGPT や Claude など、Webを読めるチャットでは、製品名を自分で書いて渡します。</p>
{box(3, chat, "依頼文をコピー")}
<h2>公開しているデータ</h2>
<ul class="bullets">
<li><a href="llms.txt">llms.txt</a> … AI向けの案内。データの場所、照合の手順、結果の扱い方</li>
<li><a href="api/vulns.jsonl">api/vulns.jsonl</a> … 直近{aifeed.DAYS}日に更新された件と悪用確認済みの件を、1行1件のJSONで</li>
<li><a href="api/recent.md">api/recent.md</a> … 悪用確認済みの件と新しい{aifeed.RECENT}件の、1件1行の一覧</li>
<li><a href="feed.xml">RSS</a> … 新着と追記。製品ごとのRSSは<a href="products.html">製品別の一覧</a>から</li>
</ul>
<p>データは1時間ごとに更新します。登録なしで、個人・業務を問わず読み込んで使えます。</p>{mcp}{paid}
<h2>知っておいてほしいこと</h2>
<ul class="bullets">
<li>載っているのは、深刻度が高い件（CVSS 7.0以上）と、実際に悪用が確認された件だけです。「該当なし」は「安全」を意味しません。</li>
<li>ライブラリの検査は、npm audit、pip-audit、osv-scanner、Dependabot などの専用の道具と併用してください。このサイトが役立つのは、それらが見ないOS、ミドルウェア、ネットワーク機器、業務ソフトと、いま悪用されている件の把握です。</li>
<li>AIの判定は誤ることがあります。対応を決める前に、各記事の出典（NVD、開発元の案内）で影響するバージョンを確認してください。</li>
</ul>'''


def danger_key(it):
    """危ない順に並べるためのキー。悪用確認済み、深刻度、悪用される確率の順に見る。
    並べ替えは順序を保つので、同じ危なさの件は元の並び（更新の新しい順）のままになる。"""
    f = it["facts"]
    return (0 if f.get("kev") else 1, -((f.get("cvss") or {}).get("score") or 0),
            -((f.get("epss") or {}).get("score") or 0))


def search_index(ordered, cfg):
    """ブラウザでの検索と「自分の製品」に使う索引。1件を短い配列にして、新しい件から上限まで入れる。
    並びは [CVE番号, 見出し, 製品名, 要約, 原文の冒頭, スコア, 深刻度, 悪用確認, 更新日時]。"""
    n = cfg.get("filters", {}).get("max_search", 6000)
    first = sorted(ordered, key=lambda i: 0 if i["facts"].get("kev") else 1)[:n]  # 悪用確認済みは必ず入れる
    keep = {i["id"] for i in first}
    rows = []
    for it in ordered:
        if it["id"] not in keep:
            continue
        f, s = it["facts"], it["summary"]
        c = f.get("cvss")
        prods = "、".join(f'{p["vendor"]} {p["product"]}' for p in (f.get("products") or [])[:4])
        desc = " ".join((f.get("desc_en") or "").split())[:240]
        rows.append([it["id"], s["title"], prods, s["summary"], desc, c["score"] if c else None,
                     sev_class(it), 1 if f.get("kev") else 0, it["updated"]])
    return json.dumps(rows, ensure_ascii=False, separators=(",", ":"))


def feed_index(ordered, cfg):
    """自分専用のRSS（functions/feed.js）が照合に使うデータ。新しい順に、1行1件のタブ区切り。
    項目: CVE番号, 更新日時, スコア, 深刻度の表示, 悪用確認(0/1), 見出し, 要約, 直近の追記, 照合用の文（小文字）
    RSSに要るのは新しい件だけなので、件数を絞って処理を軽くする。"""
    n = cfg.get("filters", {}).get("max_feed", 1000)

    def clean(x):
        return " ".join(str(x).split())  # タブと改行を消す（区切りに使うため）
    lines = []
    for it in ordered[:n]:
        f, s = it["facts"], it["summary"]
        c = f.get("cvss")
        last = it["timeline"][-1]
        update = " ".join(last["changes"]) if last["kind"] == "update" else ""
        prods = " ".join(names.search_text(p) for p in (f.get("products") or [])[:8])
        hay = " ".join([it["id"], s["title"], prods, s["summary"], (f.get("desc_en") or "")[:300]]).lower()
        lines.append("\t".join(clean(x) for x in (
            it["id"], it["updated"], c["score"] if c else "", f'{sev_ja(c["severity"])} {c["score"]}' if c else "",
            1 if f.get("kev") else 0, s["title"], s["summary"], update, hay)))
    return "\n".join(lines) + "\n"


def hot_list(sub, pre, d="", url=""):
    """日別ページの冒頭に出す「要注意」。悪用確認済みか緊急の件を、危ない順に5件まで1行ずつ。

    d と url（その日のページの公開URL）を渡すと、この部分だけを共有するボタンを付ける。"""
    hot = [i for i in sub if i["facts"].get("kev") or sev_class(i) == "critical"][:5]
    if not hot:
        return ""
    rows, parts = [], []
    for it in hot:
        ps = it["facts"].get("products") or []
        c = it["facts"].get("cvss")
        mark = "悪用確認" if it["facts"].get("kev") else f'緊急 {c["score"]}'
        parts.append((f'{ps[0]["vendor"]} {ps[0]["product"]}' if ps else it["id"]) + f"（{mark}）")
        prod = f'<span class="hp">{E(ps[0]["vendor"])} {E(ps[0]["product"])}</span>' if ps else ""
        rows.append(f'<li class="s-{sev_class(it)}"><a href="{pre}v/{it["id"]}.html">{E(it["summary"]["title"])}</a>'
                    f'{prod}<span class="chips">{chips(it)}</span></li>')
    share = sharebar.row(sharebar.fit(f"{day_ja(d)}の要注意の脆弱性: ", parts, more=True),
                         f"{url}#hot", "この日の要注意") if url else ""
    return f'<section class="hot" id="hot"><h2>この日の要注意</h2><ol class="hotlist">{"".join(rows)}</ol>{share}</section>'


DAY_PRODUCTS = 60  # 日別ページの「関係する製品」に並べる製品の上限


def day_products(sub, pre, cfg):
    """日別ページの冒頭に出す、悪用確認済み・緊急の件に関係する製品名の一覧。

    自分の仕事に関係があるかを、記事を開かずに見分けるためのもの。悪用確認済みの件の製品を先に、
    残りを緊急の件の製品として並べる（両方に当たる製品は悪用確認の側にだけ出す）。
    「自分の製品」に登録した名前に当たる製品は、app.js が data-text を見て目立たせる。"""
    hot = [i for i in sub if i["facts"].get("kev") or sev_class(i) == "critical"]
    if not hot:
        return ""
    found, unknown = {}, 0
    for it in hot:
        ps = {slug(p): p for p in it["facts"].get("products") or []}
        if not ps:
            unknown += 1
        for sl, p in ps.items():
            r = found.setdefault(sl, {"p": p, "kev": False, "n": 0})
            r["n"] += 1
            r["kev"] = r["kev"] or bool(it["facts"].get("kev"))
    if not found:
        return ""
    has_page = cfg.get("_prod")

    def label(p):  # 製品名が開発元の名前で始まるときは、開発元を重ねて書かない
        v, name = p["vendor"], p["product"]
        return name if name.lower().startswith(v.lower()) else f"{v} {name}"

    order = sorted(found.items(), key=lambda kv: (not kv[1]["kev"], -kv[1]["n"], label(kv[1]["p"]).lower()))
    rest = len(order) - DAY_PRODUCTS
    groups = {True: [], False: []}
    for sl, r in order[:DAY_PRODUCTS]:
        inner = f'{prod_icon(r["p"])}{E(label(r["p"]))}' + (f'<b>{r["n"]}件</b>' if r["n"] > 1 else "")
        attrs = f'class="tag ptag{" kev" if r["kev"] else ""}" data-text="{E(names.search_text(r["p"]).lower())}"'
        groups[r["kev"]].append(f'<a {attrs} href="{pre}p/{sl}.html">{inner}</a>'
                                if has_page is None or sl in has_page else f'<span {attrs}>{inner}</span>')
    rows = "".join(f'<div class="prow"><h3>{name}</h3><div class="tags">{"".join(groups[k])}</div></div>'
                   for k, name in ((True, "悪用が確認された件の製品"), (False, "緊急の件の製品")) if groups[k])
    notes = "".join(filter(None, [
        f"ほかに {rest}製品あります。" if rest > 0 else "",
        f"製品情報がまだ付いていない件が {unknown}件あります。" if unknown else ""]))
    return f'''<section class="dprod" id="prods"><h2>関係する製品（悪用確認・緊急）</h2>
<p class="fine">この日の悪用確認済み・緊急の {len(hot)}件が対象とする製品です。名前を選ぶと、その製品の一覧を開きます。{notes}</p>
<p class="myhit" id="myhit" hidden></p>
{rows}</section>'''


def day_ja(d):
    """2026-11-26 → 2026年11月26日"""
    y, m, dd = d.split("-")
    return f"{y}年{int(m)}月{int(dd)}日"


DAY_IMAGES = 31  # 日別ページの共有用の画像を作る日数（新しい順）


def day_desc(d, total, crit, kev):
    """日別ページの説明文。SNSのリンクカードにも同じ文を出す。"""
    return f"{day_ja(d)}に掲載した脆弱性 {total}件の一覧。うち緊急 {crit}件。この日に悪用が確認された件は {kev}件。"


def kev_by_day(items):
    """悪用確認済みになった日（日本時間）ごとの件。その日より前に掲載した件も、悪用確認になった日に入る。"""
    out = {}
    for i in items:
        at = kev_at(i)
        if at:
            out.setdefault(jst(at, "%Y-%m-%d"), []).append(i)
    return out


def day_counts(sub, kev):
    """その日の (掲載件数, 緊急の件数, 悪用確認の件数)。

    sub: その日に掲載した件  kev: その日に悪用確認になった件（kev_by_day の1日ぶん）"""
    return len(sub), sum(1 for i in sub if sev_class(i) == "critical"), len(kev)


def keep_pages(ordered, cfg):
    """ページを作る件を選ぶ。返り値: (作る件, 外した件数)

    Cloudflare Pages は1回の公開が2万ファイルまで。記事は1件1ページなので、
    悪用確認済みの件を優先し、残りを更新の新しい順に max_pages 件まで載せる。
    外れた件も data/ には残り、追記が入って更新されればまた載る。"""
    n = cfg.get("filters", {}).get("max_pages", 12000)
    if len(ordered) <= n:
        return ordered, 0
    first = sorted(ordered, key=lambda i: 0 if i["facts"].get("kev") else 1)[:n]  # 並びは保たれる
    keep = {i["id"] for i in first}
    return [i for i in ordered if i["id"] in keep], len(ordered) - len(keep)


def keep_products(prod, cfg):
    """製品ページを作る製品を選ぶ（1製品につきページとRSSの2ファイル）。件数の多い順、同数なら更新の新しい順。"""
    n = cfg.get("filters", {}).get("max_product_pages", 3000)
    if len(prod) <= n:
        return prod
    top = sorted(prod.items(), key=lambda kv: (len(kv[1]["items"]), kv[1]["items"][0]["updated"]), reverse=True)
    return dict(top[:n])


def build(root, out, cfg, items, now):
    here = os.path.dirname(os.path.abspath(__file__))
    if os.path.exists(out):
        shutil.rmtree(out)
    for d in ("v", "p", "m", "d", "og", "hero", "static"):
        os.makedirs(os.path.join(out, d))
    for fn in ("style.css", "app.js", "icon.svg", "icon-192.png", "apple-touch-icon.png"):
        shutil.copy(os.path.join(here, "..", "static", fn), os.path.join(out, "static", fn))
    # 指定が無くても /favicon.ico を見に来るブラウザや検索エンジンのために、直下にも置く
    shutil.copy(os.path.join(here, "..", "static", "favicon.ico"), os.path.join(out, "favicon.ico"))

    def w(path, text):
        with open(os.path.join(out, path), "w", encoding="utf-8") as f:
            f.write(text)

    ordered = sorted(items.values(), key=lambda i: i["updated"], reverse=True)
    ordered, dropped = keep_pages(ordered, cfg)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    # 製品ごとの件。記事ページが製品ページへリンクするので、先に決めておく
    prod = {}
    for it in ordered:
        for p in it["facts"].get("products") or []:
            prod.setdefault(slug(p), {"p": p, "items": []})["items"].append(it)
    n_prod_all = len(prod)
    prod = keep_products(prod, cfg)
    cfg["_prod"] = set(prod)

    # 共有用の画像（新しい300件）。作れた記事のページにだけ、画像の指定を入れる。
    cfg["_og"] = {it["id"] for it in ordered[:300] if og_image(cfg, out, it)}

    for it in ordered:
        w(f'v/{it["id"]}.html', item_page(cfg, it))

    # トップ
    day = (now - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    new24 = sum(1 for i in ordered if i["first_seen"] >= day)
    upd24 = sum(1 for i in ordered if i["updated"] >= day and len(i["timeline"]) > 1)
    kev24 = sum(1 for i in ordered if i["updated"] >= day and i["facts"].get("kev"))
    # 掲載日（日本時間）ごとの件。日別ページと、月別の表のもとになる
    days = {}
    for i in ordered:
        days.setdefault(jst(i["first_seen"], "%Y-%m-%d"), []).append(i)
    dkeys = sorted(days, reverse=True)
    kdays = kev_by_day(ordered)
    months = sorted({d[:7] for d in dkeys}, reverse=True)
    dlinks = "".join(f'<a class="tag" href="d/{d}.html">{int(d[5:7])}月{int(d[8:])}日 <b>{len(days[d])}</b></a>' for d in dkeys[:14])
    mlinks = "".join(f'<a class="tag" href="m/{m}.html">{m[:4]}年{int(m[5:])}月</a>' for m in months[:12])
    site_desc = cfg.get("description") or cfg.get("tagline", "")  # 検索結果に出る説明文。画面の紹介文（tagline）とは別に書ける
    host = cfg["site_url"].split("//")[-1].split("/")[0]  # zeijaku.com
    site_ld = '<script type="application/ld+json">' + json.dumps({
        "@context": "https://schema.org", "@type": "WebSite", "name": cfg["site_name"],
        "alternateName": [host.split(".")[0], host],  # ドメイン名での検索に備えた別名
        "url": cfg["site_url"].rstrip("/") + "/", "inLanguage": "ja",
        "description": site_desc}, ensure_ascii=False) + "</script>"
    head = f'''<section class="hero">
<h1>{E(cfg.get("headline", cfg["site_name"]))}</h1>
<p>{E(cfg.get("tagline", ""))}</p>
<dl class="stats"><div><dt>新着</dt><dd>{new24}</dd></div><div><dt>追記</dt><dd>{upd24}</dd></div><div><dt>悪用確認</dt><dd>{kev24}</dd></div></dl>
<p class="fine">数字は直近24時間。最終確認 <time datetime="{stamp}">{jst(stamp)}</time>（1時間ごとに自動更新）</p>
</section>
{slides(cfg, out, ordered)}
<aside class="cta"><h3>自分のプロジェクトに関係する脆弱性を、AIに調べさせる</h3>
<p>Claude Code や Cursor などに依頼文を1つ渡すと、このサイトのデータと依存関係を照らし合わせます。無料、登録不要。</p>
<a class="btn" href="ai.html">使い方を見る</a></aside>
<p class="mybar" id="mybar"><a href="my.html">使っている製品を登録</a>すると、関係する件だけをまとめて見られます（登録不要、このブラウザに保存）。</p>
{sponsor(cfg, "")}'''
    w("index.html", page(cfg, "", cfg["site_name"],
                         head + list_block(ordered[:100], "", cfg) + alert_cta(cfg, "") +
                         f'<section><h2>日別の一覧</h2><div class="tags">{dlinks}</div></section>'
                         f'<section><h2>月別の一覧</h2><div class="tags">{mlinks}</div></section>',
                         site_desc, "", jsonld=site_ld))

    # 日別（その日に掲載した件の一覧。トップから外れた記事への入口にもなる）
    for n, d in enumerate(dkeys):
        days[d].sort(key=danger_key)
        kev_d = kdays.get(d, [])
        total, crit, kev = day_counts(days[d], kev_d)
        # 「要注意」には、前から載っていてこの日に悪用確認になった件も入れる
        seen = {i["id"] for i in days[d]}
        watch = sorted([i for i in kev_d if i["id"] not in seen] + days[d], key=danger_key)
        m = d[:7]
        newer = f'<a href="{dkeys[n - 1]}.html">← {day_ja(dkeys[n - 1])}</a>' if n > 0 else ""
        older = f'<a href="{dkeys[n + 1]}.html">{day_ja(dkeys[n + 1])} →</a>' if n + 1 < len(dkeys) else ""
        body = f'''<p class="crumbs"><a href="../index.html">新着</a> / <a href="../m/{m}.html">{m[:4]}年{int(m[5:])}月</a> / {day_ja(d)}</p>
<h1>{day_ja(d)}に掲載した脆弱性</h1>
<p>この日に掲載した {total}件（うち緊急 {crit}件）を、危ない順（悪用確認済み、深刻度の高い順）に載せています。この日に悪用が確認された件は {kev}件です（前から載っていた件を含みます）。日付は日本時間です。</p>
<p class="daynav">{newer}{older}</p>
{day_products(watch, "../", cfg)}
{hot_list(watch, "../", d, public_url(cfg, f"d/{d}.html"))}''' + list_block(days[d], "../", cfg)
        # 共有用の画像は新しい日だけ（SNSで紹介するのは前日のページ。ファイルを増やしすぎない）
        og = f"og/d-{d}.jpg" if n < DAY_IMAGES and thumb.daily_image(
            os.path.join(out, "og", f"d-{d}.jpg"), title=f"{int(d[5:7])}月{int(d[8:])}日の脆弱性",
            counts=(total, crit, kev), site=cfg["site_name"], seed=d) else ""
        w(f"d/{d}.html", page(cfg, "../", f"{day_ja(d)}の脆弱性", body,
                              day_desc(d, total, crit, kev), f"d/{d}.html", og,
                              jsonld=crumbs_ld(cfg, [("新着", ""), (f"{m[:4]}年{int(m[5:])}月", f"m/{m}.html"), (day_ja(d), f"d/{d}.html")])))

    # 月別（日ごとの件数の表。記事そのものは日別ページに並べる）
    for m in months:
        rows, tot = [], [0, 0, 0]
        for d in (x for x in dkeys if x[:7] == m):
            c = day_counts(days[d], kdays.get(d, []))
            tot = [a + b for a, b in zip(tot, c)]
            rows.append(f'<tr><th><a href="../d/{d}.html">{day_ja(d)}</a></th><td>{c[0]}</td><td>{c[1]}</td><td>{c[2]}</td></tr>')
        title = f"{m[:4]}年{int(m[5:])}月"
        body = f'''<p class="crumbs"><a href="../index.html">新着</a> / {title}</p>
<h1>{title}に掲載した脆弱性</h1>
<p>日付を選ぶと、その日に掲載した件の一覧を開きます。この月の掲載は {tot[0]}件（うち緊急 {tot[1]}件）、悪用が確認された件は {tot[2]}件です。悪用確認は、確認された日に数えています。</p>
<div class="scroll"><table class="days"><tr><th>掲載日</th><td>掲載</td><td>緊急</td><td>悪用確認</td></tr>{"".join(rows)}</table></div>'''
        w(f"m/{m}.html", page(cfg, "../", f"{title}の脆弱性", body,
                              f"{title}に掲載した脆弱性 {tot[0]}件を、日ごとの件数でまとめた一覧。", f"m/{m}.html",
                              jsonld=crumbs_ld(cfg, [("新着", ""), (title, f"m/{m}.html")])))

    # 製品別（検索からの入口になるページ。製品ごとのRSSも出す）
    for sl, v in prod.items():
        name = v["p"]["product"]
        body = f'''<p class="crumbs"><a href="../products.html">製品別</a> / {E(name)}</p>
<h1>{E(name)} の脆弱性</h1>
<p>{E(v["p"]["vendor"])} {E(name)} に関する脆弱性の新着と追記を、新しい順に載せています。<a href="{sl}.xml">この製品だけのRSS</a></p>
<p><button type="button" class="watchbtn" data-watch="{E(name.lower())}" hidden>「自分の製品」に登録する</button></p>
{alert_cta(cfg, "../", name)}''' + list_block(v["items"], "../", cfg, False)
        w(f"p/{sl}.html", page(cfg, "../", f"{name} の脆弱性", body,
                               f"{name} の脆弱性情報の新着と追記。", f"p/{sl}.html",
                               jsonld=crumbs_ld(cfg, [("製品別", "products.html"), (name, f"p/{sl}.html")])))
        w(f"p/{sl}.xml", rss(cfg, v["items"], f'{name} の脆弱性 | {cfg["site_name"]}', f"p/{sl}.xml"))
    plist = "".join(
        f'<li>{prod_icon(v["p"])}<a href="p/{sl}.html">{E(v["p"]["product"])}</a><span>{E(v["p"]["vendor"])}</span><b>{len(v["items"])}</b></li>'
        for sl, v in sorted(prod.items(), key=lambda kv: -len(kv[1]["items"])))
    w("products.html", page(cfg, "", "製品別の一覧",
                            f'<h1>製品別の一覧</h1><p>製品名を選ぶと、その製品の脆弱性だけを追えます。</p><ul class="plist">{plist}</ul>',
                            "製品ごとの脆弱性一覧。", "products.html"))

    # 分析（掲載中の件を項目ごとに数えたページ）
    w("insights.html", page(cfg, "", "数字で見る脆弱性", insights.body(ordered, now, icon_kind, ICONS, public_url(cfg, "insights.html")),
                            "掲載中の脆弱性を、種類、攻撃の条件、開発元などで数えた集計。", "insights.html"))

    # 固定ページ
    pay = cfg.get("payments", {})
    def paybtn(key, text):
        return f'<a class="btn" href="{E(pay[key])}" rel="noopener">{text}</a>' if pay.get(key) else '<p class="fine">申し込みの受付を準備しています。</p>'
    if alerts_on(cfg):
        w("alerts.html", page(cfg, "", "メール通知", f'''<h1>使っている製品の脆弱性だけを、メールで受け取る</h1>
<p>製品名を登録しておくと、その製品に新しい脆弱性が出たとき、または掲載済みの件に追記があったときに、1時間以内にメールでお知らせします。</p>
<ul class="bullets"><li>登録できる製品名は10個まで</li><li>深刻度の下限を選べます（例: 重要以上だけ）</li><li>攻撃での悪用が確認されたときは、深刻度にかかわらず通知</li><li>いつでも解約できます</li></ul>
<p class="price">{E(pay.get("alert_price", ""))}</p>
{paybtn("alert_link", "申し込む")}
<p class="fine">サイトの記事と製品別RSSは、これまでどおり無料で読めます。</p>''',
                          "製品名を登録すると、その製品の脆弱性だけをメールで受け取れます。", "alerts.html"))
    if cfg.get("sponsor", {}).get("enabled"):  # スポンサー枠を出すときだけ、申し込みページを作る
        w("support.html", page(cfg, "", "スポンサー", f'''<h1>スポンサー枠</h1>
<p>トップと全記事の下部に、社名・リンク・一言を掲載します。{E(pay.get("sponsor_price", ""))}。申し込みから掲載まで、やり取りは不要です。</p>
{paybtn("sponsor_link", "スポンサー枠を申し込む")}
<p class="fine">掲載料は運営費（AIの利用料とサーバー代）に充てます。</p>''', "スポンサー枠の案内。", "support.html"))
    if selling(cfg):  # 有料のものを出しているあいだだけ作る
        lg = cfg.get("legal") or {}
        if not (lg.get("seller") and lg.get("email")):
            print("[warn] 有料のものを出していますが、特定商取引法に基づく表記の事業者名かメールアドレスが空です（config の legal）")
        w("tokushoho.html", page(cfg, "", "特定商取引法に基づく表記", legal_page(cfg),
                                 "特定商取引法に基づく表記。", "tokushoho.html"))
    w("privacy.html", page(cfg, "", "プライバシーポリシー", privacy_page(cfg),
                           "利用者の情報の扱い。閲覧の記録、ブラウザに保存するもの、AI向けの窓口（MCP）で受け取るもの。", "privacy.html"))
    w("about.html", page(cfg, "", "編集方針と出典", '''<h1>編集方針と出典</h1>
<h2>情報の出どころ</h2><p>記事は、次の公開情報だけをもとに作っています。他のニュースサイトの記事は材料にしていません。</p>
<ul class="bullets"><li>NVD（米国立標準技術研究所の脆弱性データベース）</li><li>CISA KEV（米サイバーセキュリティ庁による、悪用が確認された脆弱性の一覧）</li><li>JVN iPedia（IPAとJPCERT/CCが運営する脆弱性対策情報データベース）</li><li>FIRST EPSS（悪用される確率の推定値）</li></ul>''' + deps_credit(cfg) + '''
<p class="fine">This product uses the NVD API but is not endorsed or certified by the NVD.</p>
<h2>掲載の基準</h2><p>CVSSスコアが7.0以上のもの、または攻撃での悪用が確認されたもの（CISA KEVに載ったもの）を載せています。</p>
<h2>AIの使い方</h2><p>要約文はAIが書いています。AIには出典の内容だけを渡し、書かれた数値や番号が出典にあるかを機械的に照合して、合わない要約は掲載しません。更新履歴の文は、数値の差分から機械的に作っています。</p>
<h2>追記の方針</h2><p>同じ脆弱性の続報は新しい記事にせず、同じページの更新履歴に時刻つきで追記します。</p>
<h2>広告と紹介リンク</h2><p>広告と、紹介料が発生するリンクには「広告」「PR」と表示しています。掲載の有無や記事の内容は、紹介料の影響を受けません。</p>
<h2>免責</h2><p>内容の正確さには注意していますが、誤りが残ることがあります。対応の判断は、必ず出典の原文と開発元の案内で確認してください。</p>''',
                         "情報源、掲載基準、AIの使い方、追記の方針。", "about.html"))

    w("feed.xml", rss(cfg, ordered, cfg["site_name"], "feed.xml"))
    base = cfg["site_url"].rstrip("/")
    aifeed.write(out, cfg, ordered, now)
    n_paid = paidapi.write(out, cfg, ordered, now)
    if n_paid:
        print(f"[info] 有料API（x402）: {n_paid}件を索引に入れました（{cfg['x402'].get('network')}）")
    n_deps = osv.write(out, cfg, items, root, now)
    if n_deps:
        print(f"[info] 依存ファイルの照合: {n_deps}行の索引を作りました（有料APIの /api/v1/deps）")
    w("search.json", search_index(ordered, cfg))
    with open(os.path.join(out, "feed-index.txt"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(feed_index(ordered, cfg))  # 改行を \n に固定する（functions/feed.js が行の区切りに使う）
    w("search.html", page(cfg, "", "検索", '''<h1>サイト全体から探す</h1>
<p>製品名、CVE番号、キーワードで、掲載中の記事を探せます。空白で区切ると、すべてを含む記事に絞ります。英語の原文の説明も対象なので、製品名がまだ登録されていない記事も見つかります。</p>
<input id="sq" class="qbox" type="search" placeholder="例: ffmpeg、wordpress、CVE-2026-12345" aria-label="サイト全体から探す" autofocus>
<p id="sinfo" class="fine" role="status"></p>
<div class="list" id="results"></div>
<noscript><p>検索にはJavaScriptが必要です。<a href="products.html">製品別の一覧</a>からも探せます。</p></noscript>''',
                          "掲載中の脆弱性を、製品名、CVE番号、キーワードで検索。", "search.html"))
    w("my.html", page(cfg, "", "自分の製品", '''<h1>自分の製品</h1>
<p>使っている製品やライブラリの名前を登録すると、関係しそうな記事だけをここに並べます。各一覧の「自分の製品」ボタンでも絞り込めます。</p>
<form id="wform" class="tools"><input id="winput" class="qbox" type="text" placeholder="例: wordpress、nginx、fortigate" aria-label="登録する製品名" maxlength="60" autocomplete="off"><button type="submit" class="btn">登録</button></form>
<div id="wlist" class="tags" aria-label="登録した製品（押すと外れます）"></div>
<p id="winfo" class="fine" role="status"></p>
<section id="myfeed" class="myfeed" data-base="''' + E(base) + '''" hidden>
<h2>新着を受け取る（自分専用のRSS）</h2>
<p>登録した製品だけのRSSです。下のURLを Slack やRSSリーダーに登録すると、新着と追記が届きます。</p>
<p class="feedopts"><label><input type="radio" name="fmin" value="" checked> すべて（重要以上）</label><label><input type="radio" name="fmin" value="9"> 緊急だけ</label><label><input type="radio" name="fmin" value="kev"> 悪用確認済みだけ</label></p>
<div class="prompt"><pre id="feedurl"></pre><button type="button" data-copy="feedurl">URLをコピー</button></div>
<ul class="bullets">
<li><b>Slack</b>: RSSアプリを追加し、届けたいチャンネルで <code>/feed subscribe （上のURL）</code> と入力します。</li>
<li><b>メール</b>: Outlook の「RSSフィード」にURLを追加するか、RSSをメールで届けるサービスにURLを登録します。</li>
<li><b>Teams、Discord、RSSリーダー</b>: RSSを読める連携やアプリに、URLをそのまま登録します。</li>
</ul>
<p class="fine">「緊急だけ」を選んでも、悪用が確認された件は深刻度にかかわらず届きます。製品の登録を変えるとURLも変わるので、登録し直してください。</p>
</section>
<div class="list" id="results"></div>
<p class="fine">登録した名前は、このブラウザの中だけに保存されます。ほかの端末とは共有されず、ブラウザのデータを消すと登録も消えます。RSSを使う場合は、製品名がURLに含まれてサーバーに届きますが、こちらでは保存しません。名前が部分的に一致した記事を出すので、関係のない件が混ざることがあります。</p>
<noscript><p>この機能にはJavaScriptが必要です。</p></noscript>''',
                      "使っている製品を登録して、関係する脆弱性だけを見る。登録はブラウザ内に保存。", "my.html"))
    w("ai.html", page(cfg, "", "AIで使う", ai_page(base, cfg),
                      "このサイトをAIに読ませて、自分のプロジェクトに関係する脆弱性を調べる方法。Claude Code や Cursor に渡す依頼文つき。", "ai.html"))

    # サイトマップ。更新日時を付けて、検索エンジンが変わったページから見に来られるようにする
    urls = [(f"{base}/", stamp), (f"{base}/products", stamp), (f"{base}/insights", stamp),
            (f"{base}/ai", ""), (f"{base}/search", ""), (f"{base}/about", ""), (f"{base}/privacy", "")]
    urls += [(f'{base}/v/{i["id"]}', i["updated"]) for i in ordered]
    urls += [(f"{base}/p/{sl}", max(i["updated"] for i in v["items"])) for sl, v in prod.items()]
    urls += [(f"{base}/d/{d}", max(i["updated"] for i in days[d])) for d in dkeys]
    urls += [(f"{base}/m/{m}", "") for m in months]
    w("sitemap.xml", '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' +
      "".join(f"<url><loc>{E(u)}</loc>" + (f"<lastmod>{m}</lastmod>" if m else "") + "</url>" for u, m in urls) + "</urlset>")
    w("robots.txt", f"User-agent: *\nAllow: /\nSitemap: {base}/sitemap.xml\n")
    # サイト自体の不具合を見つけた人のための連絡先（RFC 9116）。期限は実行のたびに先へ延びる
    contact = (cfg.get("legal") or {}).get("email")
    if contact:
        os.makedirs(os.path.join(out, ".well-known"), exist_ok=True)
        w(".well-known/security.txt", f"Contact: mailto:{contact}\n"
          f"Expires: {(now + timedelta(days=180)).strftime('%Y-%m-%dT%H:%M:%SZ')}\n"
          f"Preferred-Languages: ja, en\nCanonical: {base}/.well-known/security.txt\n")
    if cfg.get("indexnow_key"):  # IndexNow（Bing などへの更新通知）の鍵。サイトの持ち主であることの確認に使われる
        w(f'{cfg["indexnow_key"]}.txt', cfg["indexnow_key"])

    # 無いページを開いたときの案内。どの階層のURLでも出るので、リンクは / から書く
    w("404.html", page(cfg, "/", "ページが見つかりません", '''<h1>ページが見つかりません</h1>
<p id="gone" hidden></p>
<p>掲載から時間がたった記事は、ページを外しています。新しい件は<a href="/">新着の一覧</a>から、製品ごとの件は<a href="/products">製品別の一覧</a>から探せます。</p>''',
                           "ページが見つかりません。", "404.html", extra_head='<meta name="robots" content="noindex">'))

    # 公開できるファイル数（2万）に近づいたら、実行ログで知らせる
    n_files = sum(len(fs) for _, _, fs in os.walk(out))
    if dropped or n_prod_all > len(prod):
        print(f"[info] ページ数の上限のため、古い記事 {dropped}件と製品ページ {n_prod_all - len(prod)}件を外しました")
    print(f"[{'warn' if n_files > 18000 else 'info'}] 公開するファイル {n_files}個（Cloudflare Pages の上限は20000個）")
    return len(ordered), len(prod)
