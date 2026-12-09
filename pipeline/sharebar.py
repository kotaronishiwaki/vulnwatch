"""ページの一部分（グラフ、表、一覧）だけをSNSで共有するボタンの列を作る。

共有する文は、集計した数字や製品名から機械的に組み立てる（AIに書かせない）。
リンクは、その部分の位置（#目印）を付けたURLにする。
"""
import html
from urllib.parse import quote

E = html.escape

# Xは全角を2、半角を1と数えて280まで。URL（23として数えられる）と空白の分を引いておく。
MAX = 240


def weight(s):
    """Xの数え方での長さ（全角は2、半角は1）。"""
    return sum(1 if ord(ch) < 0x1100 else 2 for ch in s)


def fit(head, parts, lead="", sep="、", more=False):
    """head のあとに parts を、Xの上限に収まるところまで並べる。

    lead: 1つ以上並べられたときだけ head のあとに入れる文（「新しい順: 」など）
    more: 入りきらなかった分を「ほかn件」と書く"""
    out = ""
    for n, p in enumerate(parts):
        rest = len(parts) - n - 1
        cand = out + (sep if n else "") + p
        tail = f"{sep}ほか{rest}件" if more and rest else ""
        if weight(head + lead + cand + tail) > MAX:
            if more and n:
                out += f"{sep}ほか{len(parts) - n}件"
            break
        out = cand
    return head + lead + out if out else head


def row(text, url, what):
    """共有ボタンの列。text: 投稿に入れる文  url: 共有するURL  what: 何を共有するか（読み上げ用）"""
    t, u = quote(text, safe=""), quote(url, safe="")
    return f'''<div class="share sm" role="group" aria-label="{E(what)}を共有">
<a href="https://twitter.com/intent/tweet?text={t}&url={u}" rel="noopener">Xで共有</a>
<a href="https://bsky.app/intent/compose?text={quote(text + " " + url, safe="")}" rel="noopener">Blueskyで共有</a>
<a href="https://social-plugins.line.me/lineit/share?url={u}&text={t}" rel="noopener">LINEで送る</a>
<button type="button" data-url="{E(url)}">リンクをコピー</button>
</div>'''
