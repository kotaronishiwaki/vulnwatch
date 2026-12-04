"""トップページのスライド用の画像を作る（動画サムネイル風）。

横長（1600x600、パソコン向け）と 16:9（1280x720、スマホ向け）の2種類を作る。

背景は2通り。
- assets/bg/ に製品の種類ごとの画像（os.jpg、network-2.jpg など）があれば、それを暗くして敷く。
  AIで作った画像を置く場所。文字の入っていない絵だけを置く（文字は下の処理で事実データから描く）。
- 無ければ、種類ごとに色と模様を変えた背景をその場で描き、右側に種類の線画を置く。
どちらも、同じ種類が並んでも同じ絵にならないよう、CVE番号で絵柄を選ぶ。
実行のたびに画像生成のAPIを呼ぶことはしない。Pillow が無ければ何もしない。
"""
import glob
import math
import os
import random
import zlib

BG_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "assets", "bg")
VARIANTS = 3  # 描く背景の、種類ごとの絵柄の数
# 種類ごとの (模様, 色)
KIND_STYLE = {
    "os": ("circuit", (90, 170, 255)), "server": ("circuit", (70, 225, 200)), "nas": ("circuit", (165, 150, 255)),
    "db": ("circuit", (195, 140, 255)), "ai": ("circuit", (255, 110, 220)),
    "network": ("nodes", (80, 205, 255)), "cloud": ("nodes", (130, 185, 255)), "web": ("nodes", (80, 235, 225)),
    "mail": ("nodes", (140, 165, 255)),
    "security": ("hex", (110, 255, 170)), "auth": ("hex", (255, 205, 110)),
    "dev": ("code", (140, 255, 120)), "lib": ("code", (175, 160, 255)), "browser": ("code", (105, 220, 255)),
    "app": ("code", (120, 200, 255)),
}

SIZES = {"wide": (1600, 600), "tall": (1280, 720)}  # 名前: (幅, 高さ)
SEV_COL = {"critical": (226, 28, 58), "high": (240, 120, 0), "medium": (200, 150, 0),
           "low": (40, 150, 95), "none": (110, 124, 150)}
YELLOW = (255, 214, 0)
LINE_H = 1.16
FONTS_JP = (
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc",
    "/usr/share/fonts/noto-cjk/NotoSansCJK-Bold.ttc",
    "/usr/share/fonts/truetype/noto/NotoSansCJK-Bold.ttc",
    "/System/Library/Fonts/ヒラギノ角ゴシック W6.ttc",
    "C:/Windows/Fonts/YuGothB.ttc",
    "C:/Windows/Fonts/meiryob.ttc",
)


def _font_path():
    return next((p for p in FONTS_JP if os.path.exists(p)), None)


class _Pen:
    """24x24の升目で指定した線画を、位置と倍率を変えて描く。"""

    def __init__(self, d, ox, oy, s, w, col):
        self.d, self.ox, self.oy, self.s, self.w, self.col = d, ox, oy, s, w, col

    def _p(self, x, y):
        return (self.ox + x * self.s, self.oy + y * self.s)

    def line(self, *pts, close=False):
        ps = [self._p(x, y) for x, y in pts]
        if close:
            ps.append(ps[0])
        self.d.line(ps, fill=self.col, width=self.w, joint="curve")
        r = self.w / 2
        for x, y in ps:  # 線の端と角を丸くする
            self.d.ellipse([x - r, y - r, x + r, y + r], fill=self.col)

    def rrect(self, x0, y0, x1, y1, r=2):
        self.d.rounded_rectangle([*self._p(x0, y0), *self._p(x1, y1)], r * self.s, outline=self.col, width=self.w)

    def ell(self, x0, y0, x1, y1):
        self.d.ellipse([*self._p(x0, y0), *self._p(x1, y1)], outline=self.col, width=self.w)

    def arc(self, x0, y0, x1, y1, a0, a1):
        self.d.arc([*self._p(x0, y0), *self._p(x1, y1)], a0, a1, fill=self.col, width=self.w)

    def dot(self, x, y):
        cx, cy = self._p(x, y)
        r = self.w * 0.8
        self.d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=self.col)


def _draw_kind(p, kind):
    if kind == "os":
        p.rrect(3, 4, 21, 16); p.line((8, 20), (16, 20)); p.line((12, 16), (12, 20))
    elif kind == "server":
        p.rrect(3, 4, 21, 11, 1.5); p.rrect(3, 13, 21, 20, 1.5)
        p.dot(7, 7.5); p.dot(7, 16.5); p.line((11, 7.5), (17, 7.5)); p.line((11, 16.5), (17, 16.5))
    elif kind == "network":
        p.rrect(3, 14, 21, 21); p.dot(7, 17.5); p.dot(11, 17.5); p.line((12, 14), (12, 10))
        p.arc(8, 6, 16, 14, 215, 325); p.arc(5, 2.5, 19, 16.5, 222, 318)
    elif kind == "security":
        p.line((12, 3), (20, 6), (20, 12), (17.6, 17.4), (12, 21), (6.4, 17.4), (4, 12), (4, 6), close=True)
        p.line((9, 12), (11, 14), (15, 10))
    elif kind == "nas":
        p.rrect(5, 3, 19, 21); p.line((9, 8), (15, 8)); p.line((9, 12), (15, 12)); p.dot(12, 17)
    elif kind == "cloud":
        p.arc(2.5, 10, 10.5, 18, 90, 262); p.arc(6, 3.5, 18, 15.5, 188, 352)
        p.arc(13.2, 9.4, 21.8, 18, 280, 90); p.line((6.5, 18), (17.5, 18))
    elif kind == "web":
        p.ell(3, 3, 21, 21); p.line((3, 12), (21, 12)); p.ell(8.2, 3, 15.8, 21)
    elif kind == "db":
        p.ell(4, 3, 20, 9); p.line((4, 6), (4, 18)); p.line((20, 6), (20, 18))
        p.arc(4, 9, 20, 15, 0, 180); p.arc(4, 15, 20, 21, 0, 180)
    elif kind == "dev":
        p.line((8, 7), (3, 12), (8, 17)); p.line((16, 7), (21, 12), (16, 17)); p.line((13.5, 5), (10.5, 19))
    elif kind == "ai":
        p.rrect(6, 6, 18, 18); p.rrect(10, 10, 14, 14, 0.5)
        for a in (9, 15):
            p.line((a, 2), (a, 6)); p.line((a, 18), (a, 22)); p.line((2, a), (6, a)); p.line((18, a), (22, a))
    elif kind == "auth":
        p.ell(4, 11, 12, 19); p.line((10.8, 12.2), (20, 3)); p.line((17, 6), (20, 9)); p.line((14, 9), (16, 11))
    elif kind == "mail":
        p.rrect(3, 5, 21, 19); p.line((3.6, 7.4), (12, 13), (20.4, 7.4))
    elif kind == "browser":
        p.rrect(3, 4, 21, 20); p.line((3, 9), (21, 9)); p.dot(6.5, 6.5); p.dot(9.5, 6.5)
    elif kind == "lib":
        p.line((12, 3), (21, 8), (12, 13), (3, 8), close=True)
        p.line((3, 12), (12, 17), (21, 12)); p.line((3, 16), (12, 21), (21, 16))
    else:  # app
        p.line((12, 3), (20, 7.5), (20, 16.5), (12, 21), (4, 16.5), (4, 7.5), close=True)
        p.line((4, 7.5), (12, 12), (20, 7.5)); p.line((12, 12), (12, 21))


def _wrap(d, text, font_at, max_w, max_h, sizes, max_lines=3):
    """幅と高さに収まる最大の文字サイズと行分けを選ぶ。収まらなければ最小サイズで末尾を省く。"""
    words = text.split(" ")
    for size in sizes:
        f = font_at(size)
        lines, cur = [], ""
        for wd in words:
            t = (cur + " " + wd).strip()
            if d.textlength(t, font=f) <= max_w:
                cur = t
                continue
            if cur:
                lines.append(cur)
            cur = ""
            for ch in wd:  # 1語が長すぎる（日本語など）ときは文字単位で折る
                if d.textlength(cur + ch, font=f) > max_w:
                    lines.append(cur)
                    cur = ""
                cur += ch
        lines.append(cur)
        if len(lines) <= max_lines and len(lines) * size * LINE_H <= max_h:
            return f, lines
    lines = lines[:max(1, min(max_lines, int(max_h // (size * LINE_H))))]
    while lines[-1] and d.textlength(lines[-1] + "…", font=f) > max_w:
        lines[-1] = lines[-1][:-1]
    lines[-1] += "…"
    return f, lines


def _dim(col, k):
    return tuple(int(c * k) for c in col)


def _pat_nodes(d, W, H, r, col):
    """点と、近い点どうしを結ぶ線。"""
    pts = [(r.uniform(-40, W + 40), r.uniform(-40, H + 40)) for _ in range(W * H // 8000)]
    for x, y in pts:
        for q in sorted(pts, key=lambda q: (q[0] - x) ** 2 + (q[1] - y) ** 2)[1:4]:
            if math.dist((x, y), q) < 210:
                d.line([(x, y), q], fill=_dim(col, 0.42), width=2)
    for x, y in pts:
        n = r.choice((3, 3, 4, 4, 7))
        d.ellipse([x - n, y - n, x + n, y + n], fill=col if n > 3 else _dim(col, 0.8))


def _pat_circuit(d, W, H, r, col):
    """基板の配線。升目に沿って折れ曲がり、端に丸い端子が付く。"""
    g = 40
    for _ in range(W * H // 13000):
        x, y = r.randrange(W // g + 1) * g, r.randrange(H // g + 1) * g
        pts = [(x, y)]
        dx, dy = r.choice(((1, 0), (-1, 0), (0, 1), (0, -1)))
        for _ in range(r.randint(2, 4)):
            n = r.randint(1, 5) * g
            x, y = x + dx * n, y + dy * n
            pts.append((x, y))
            k = r.choice((1, -1))  # 斜めに1升ずれてから、同じ向きに進む
            x, y = x + (dx + k * dy) * g, y + (dy + k * dx) * g
            pts.append((x, y))
        c = _dim(col, r.choice((0.3, 0.45, 0.45, 0.75)))
        d.line(pts, fill=c, width=3, joint="curve")
        (x0, y0), (x1, y1) = pts[0], pts[-1]
        d.ellipse([x0 - 5, y0 - 5, x0 + 5, y0 + 5], fill=c)
        d.ellipse([x1 - 8, y1 - 8, x1 + 8, y1 + 8], outline=col, width=3)


def _pat_hex(d, W, H, r, col):
    """六角形の升目。ところどころ塗る。"""
    s = 46
    w = s * math.sqrt(3)
    for row in range(-1, int(H / (1.5 * s)) + 2):
        for c in range(-1, int(W / w) + 2):
            cx, cy = c * w + (w / 2 if row % 2 else 0), row * 1.5 * s
            pts = [(cx + (s - 4) * math.cos(math.radians(60 * k + 30)),
                    cy + (s - 4) * math.sin(math.radians(60 * k + 30))) for k in range(6)]
            v = r.random()
            if v < 0.1:
                d.polygon(pts, fill=_dim(col, 0.28))
                d.line(pts + pts[:1], fill=col, width=3)
            elif v < 0.7:
                d.line(pts + pts[:1], fill=_dim(col, 0.32), width=2)


def _pat_code(d, W, H, r, col):
    """プログラムの行のように並ぶ棒。"""
    y, ind = 24, 0
    while y < H:
        ind = max(0, min(4, ind + r.choice((-1, 0, 0, 1))))
        x = 40 + ind * 44
        for _ in range(r.randint(1, 7)):
            w = r.randint(2, 9) * 20
            d.rounded_rectangle([x, y, x + w, y + 12], 6, fill=_dim(col, r.choice((0.2, 0.3, 0.3, 0.45, 0.85))))
            x += w + 20
        y += 34 if r.random() < 0.85 else 68


_PATTERNS = {"nodes": _pat_nodes, "circuit": _pat_circuit, "hex": _pat_hex, "code": _pat_code}
_BG, _PAT, _PHOTO, _FILES = {}, {}, {}, {}


def _pattern(shape, kind, variant):
    """種類と絵柄番号で決まる模様（黒地に光る線）。背景に「スクリーン」で重ねて使う。"""
    from PIL import Image, ImageChops, ImageDraw, ImageFilter
    key = (shape, kind, variant)
    if key not in _PAT:
        W, H = SIZES[shape]
        name, col = KIND_STYLE.get(kind, KIND_STYLE["app"])
        r = random.Random(f"{kind}-{variant}-{shape}")
        lay = Image.new("RGB", (W, H))
        _PATTERNS[name](ImageDraw.Draw(lay), W, H, r, col)
        lay = ImageChops.add(lay, lay.filter(ImageFilter.GaussianBlur(7)))  # 線をにじませて光らせる
        # 左は文字が載るので薄く、右へ行くほど濃く
        fade = Image.linear_gradient("L").rotate(90).resize((W, H)).point(lambda v: 60 + v * 150 // 255)
        lay = ImageChops.multiply(lay, Image.merge("RGB", (fade,) * 3))
        haze = Image.new("RGB", (W, H))  # 種類の色のもや。場所は絵柄ごとに変える
        hx, hy = r.uniform(0.25, 0.6) * W, r.uniform(-0.1, 0.35) * H
        ImageDraw.Draw(haze).ellipse([hx - 380, hy - 260, hx + 380, hy + 260], fill=_dim(col, 0.3))
        _PAT[key] = ImageChops.add(lay, haze.filter(ImageFilter.GaussianBlur(120)))
    return _PAT[key]


def _photo(shape, kind, cve):
    """assets/bg/ にその種類の画像があれば、暗くして大きさを合わせたものを返す。無ければ None。"""
    from PIL import Image, ImageOps
    if kind not in _FILES:
        _FILES[kind] = sorted(f for f in glob.glob(os.path.join(BG_DIR, kind + "*"))
                              if os.path.splitext(os.path.basename(f))[0].split("-")[0] == kind
                              and f.lower().endswith((".jpg", ".jpeg", ".png", ".webp")))
    files = _FILES[kind]
    if not files:
        return None
    key = (shape, files[zlib.crc32(cve.encode()) % len(files)])
    if key not in _PHOTO:
        W, H = SIZES[shape]
        try:
            im = ImageOps.fit(Image.open(key[1]).convert("RGB"), (W, H), Image.LANCZOS)
        except OSError:
            _PHOTO[key] = None
            return None
        im = Image.blend(im, Image.new("RGB", (W, H), (6, 10, 20)), 0.3)
        # 左は文字が載るので濃紺でほぼ覆い、右へ行くほど絵を見せる
        scrim = Image.linear_gradient("L").rotate(90).resize((W, H)).point(lambda v: max(0, 215 - v * 300 // 255))
        im.paste((6, 10, 20), (0, 0), scrim)
        _PHOTO[key] = im
    return _PHOTO[key]


def hero_image(path, shape, *, sev, kind, cve, badge, exploited, vendor, name, site):
    """1枚作って保存する。作れたら True。

    shape: wide（横長）か tall（16:9）
    sev: critical/high/…  kind: 絵の種類  badge: 「緊急 9.8」など  exploited: 悪用確認済みか
    vendor/name: 開発元と製品名（name は必須。製品が不明な件は見出しを渡す）
    """
    try:
        from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageFont
    except ImportError:
        return False
    fp = _font_path()
    if not fp:
        return False  # 日本語の太字フォントが無い環境では作らない（文字が出ないため）
    cache = {}

    def font_at(size):
        if size not in cache:
            cache[size] = ImageFont.truetype(fp, size)
        return cache[size]

    W, H = SIZES[shape]
    wide = shape == "wide"
    # 右側の絵の大きさと位置（24升の線画を size 倍する）
    size = 17.5
    pic = int(24 * size)
    ox = W - pic - (150 if wide else 60)
    oy = (H - pic) // 2
    cx, cy = ox + pic // 2, oy + pic // 2
    col = SEV_COL.get(sev, SEV_COL["none"])
    photo = _photo(shape, kind, cve)
    if photo:
        img = photo.copy()
        d = ImageDraw.Draw(img, "RGBA")
    else:
        # 背景: 濃紺の縦グラデーション + 右側に深刻度の色の光 + 種類ごとの模様
        if (shape, sev) not in _BG:
            bg = Image.new("RGB", (1, 2))
            bg.putpixel((0, 0), (20, 32, 56))
            bg.putpixel((0, 1), (6, 10, 20))
            bg = bg.resize((W, H), Image.BILINEAR)
            glow = Image.new("RGB", (W, H), (0, 0, 0))
            gd = ImageDraw.Draw(glow)
            gd.ellipse([cx - 300, cy - 300, cx + 300, cy + 300], fill=tuple(int(c * 0.75) for c in col))
            gd.polygon([(0, H), (0, H - 150), (520, H)], fill=tuple(int(c * 0.5) for c in col))
            glow = glow.filter(ImageFilter.GaussianBlur(110))
            _BG[(shape, sev)] = Image.composite(glow, bg, glow.convert("L").point(lambda v: min(255, int(v * 1.6))))
        img = ImageChops.screen(_BG[(shape, sev)], _pattern(shape, kind, zlib.crc32(cve.encode()) % VARIANTS))
        d = ImageDraw.Draw(img, "RGBA")
        # 右側の絵（影つき）
        _draw_kind(_Pen(d, ox + 6, oy + 8, size, 22, (0, 0, 0, 110)), kind)
        _draw_kind(_Pen(d, ox, oy, size, 22, (255, 255, 255, 255)), kind)
    d.rectangle([0, 0, W, 14], fill=col + (255,))

    # 左上: 深刻度と悪用確認の札
    x, y = 64, (48 if wide else 64)
    fb = font_at(62)
    if badge:
        w = d.textlength(badge, font=fb)
        d.rounded_rectangle([x, y, x + w + 56, y + 96], 14, fill=col + (255,))
        d.text((x + 28, y + 48), badge, font=fb, fill=(255, 255, 255), anchor="lm")
        x += w + 56 + 20
    if exploited:
        w = d.textlength("悪用確認", font=fb)
        d.rounded_rectangle([x, y, x + w + 56, y + 96], 14, fill=YELLOW + (255,))
        d.text((x + 28, y + 48), "悪用確認", font=fb, fill=(16, 16, 16), anchor="lm")

    # 中央: 開発元（小）と製品名（大、黒フチ）
    y += 96 + (30 if wide else 40)
    bottom = H - (140 if wide else 232)  # 製品名を書ける下の限界
    if vendor:
        d.text((66, y), vendor, font=font_at(44), fill=(200, 212, 232), stroke_width=3, stroke_fill=(0, 0, 0))
        y += 62
    f, lines = _wrap(d, name, font_at, ox - 64 - 50, bottom - y, (124, 108, 94, 82, 72, 64, 56))
    for ln in lines:
        d.text((64, y), ln, font=f, fill=(255, 255, 255), stroke_width=7, stroke_fill=(0, 0, 0))
        y += int(f.size * LINE_H)

    # 下: 「脆弱性」とCVE番号（横長では1行に並べる）、右下にサイト名
    fv, fc = font_at(64), font_at(58)
    if name == cve:  # CVE番号を上に大きく出した場合は、下には繰り返さない
        d.text((64, H - 52 if wide else H - 60), "脆弱性", font=fv, fill=YELLOW, stroke_width=5, stroke_fill=(0, 0, 0), anchor="ls")
    elif wide:
        d.text((64, H - 52), "脆弱性", font=fv, fill=YELLOW, stroke_width=5, stroke_fill=(0, 0, 0), anchor="ls")
        d.text((64 + d.textlength("脆弱性", font=fv) + 36, H - 52), cve, font=fc, fill=(255, 255, 255),
               stroke_width=5, stroke_fill=(0, 0, 0), anchor="ls")
    else:
        d.text((64, H - 150), "脆弱性", font=fv, fill=YELLOW, stroke_width=5, stroke_fill=(0, 0, 0), anchor="ls")
        d.text((64, H - 60), cve, font=fc, fill=(255, 255, 255), stroke_width=5, stroke_fill=(0, 0, 0), anchor="ls")
    d.text((W - 48, H - 44), site, font=font_at(30), fill=(190, 202, 224), anchor="rs")
    img.save(path, "JPEG", quality=86, optimize=True)
    return True


def daily_image(path, *, title, counts, site, seed):
    """日別ページの共有用の画像（16:9）。その日の件数を大きく出す。作れたら True。

    title: 「12月3日の脆弱性」など  counts: (掲載, 緊急, 悪用確認) の件数  seed: 絵柄を選ぶ文字列（日付）
    """
    try:
        from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageFont
    except ImportError:
        return False
    fp = _font_path()
    if not fp:
        return False
    W, H = SIZES["tall"]
    total, crit, kev = counts
    col = SEV_COL["critical" if crit or kev else "high"]
    bg = Image.new("RGB", (1, 2))
    bg.putpixel((0, 0), (20, 32, 56))
    bg.putpixel((0, 1), (6, 10, 20))
    bg = bg.resize((W, H), Image.BILINEAR)
    glow = Image.new("RGB", (W, H), (0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.ellipse([W - 520, -260, W + 160, 300], fill=_dim(col, 0.7))
    gd.polygon([(0, H), (0, H - 150), (520, H)], fill=_dim(col, 0.5))
    glow = glow.filter(ImageFilter.GaussianBlur(110))
    img = Image.composite(glow, bg, glow.convert("L").point(lambda v: min(255, int(v * 1.6))))
    img = ImageChops.screen(img, _pattern("tall", "security", zlib.crc32(seed.encode()) % VARIANTS))
    d = ImageDraw.Draw(img, "RGBA")
    d.rectangle([0, 0, W, 14], fill=col + (255,))

    d.text((64, 64), title, font=ImageFont.truetype(fp, 84), fill=(255, 255, 255), stroke_width=6, stroke_fill=(0, 0, 0))
    # 3つの数字を横に並べる。札（何の数か）の下に、件数を大きく
    fl, fu = ImageFont.truetype(fp, 46), ImageFont.truetype(fp, 54)
    cells = (("掲載", total, (58, 84, 130), (255, 255, 255)),
             ("緊急", crit, SEV_COL["critical"], (255, 255, 255)),
             ("悪用確認", kev, YELLOW, (16, 16, 16)))
    cw = (W - 128) // 3
    # 数字の大きさは3つで揃え、いちばん桁の多い数が升に収まる大きさにする
    unit = d.textlength("件", font=fu) + 14
    longest = max((f"{c[1]:,}" for c in cells), key=len)
    for size in (190, 170, 150, 130, 112, 96):
        fn = ImageFont.truetype(fp, size)
        if d.textlength(longest, font=fn) + unit <= cw - 36:
            break
    for n, (label, num, back, ink) in enumerate(cells):
        x = 64 + n * cw
        w = d.textlength(label, font=fl)
        d.rounded_rectangle([x, 232, x + w + 48, 232 + 76], 12, fill=back + (255,))
        d.text((x + 24, 232 + 38), label, font=fl, fill=ink, anchor="lm")
        s = f"{num:,}"
        hot = num > 0 and label != "掲載"
        d.text((x, 560), s, font=fn, fill=(back if hot else (255, 255, 255)), stroke_width=7, stroke_fill=(0, 0, 0), anchor="ls")
        d.text((x + d.textlength(s, font=fn) + 14, 560), "件", font=fu, fill=(200, 212, 232),
               stroke_width=4, stroke_fill=(0, 0, 0), anchor="ls")
    d.text((W - 48, H - 44), site, font=ImageFont.truetype(fp, 30), fill=(190, 202, 224), anchor="rs")
    img.save(path, "JPEG", quality=86, optimize=True)
    return True
