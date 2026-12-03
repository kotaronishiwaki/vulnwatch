"""開発元と製品名の表記。

NVDの製品情報（CPE）は `apple:macos` `redhat:enterprise_linux` のような小文字の識別子で、
そのままでは表示に向かない。ここで本来の表記（macOS、Red Hat Enterprise Linux）に直す。

製品の辞書は次の形にそろえる（`normalize()`）:
  {"vendor": 表示名, "product": 表示名, "cpe_vendor": CPEの開発元, "cpe_product": CPEの製品}

表示名は毎回 CPE の識別子から作り直すので、下の表を直せば保存済みの記事にも反映される。
製品ページのURL、アイコンの種類、絞り込みの照合は識別子のほうから作る（表記を直してもURLが変わらない）。
"""
import re

# 開発元: 識別子まるごとで引く
VENDORS = {
    "redhat": "Red Hat", "fedoraproject": "Fedora Project", "theforeman": "The Foreman",
    "checkpoint": "Check Point", "arubanetworks": "Aruba Networks", "versa-networks": "Versa Networks",
    "cloud": "Cloud Software Group", "bacnetstack": "BACnet Stack", "open-emr": "OpenEMR",
    "xen-orchestra": "Xen Orchestra", "openidentityplatform": "Open Identity Platform",
    "paloaltonetworks": "Palo Alto Networks", "tp-link": "TP-Link", "envoyproxy": "Envoy",
    "rust-lang": "Rust", "nodejs": "Node.js", "hp": "HP", "hpe": "HPE", "sap": "SAP",
    "ibm": "IBM", "gnu": "GNU", "gnome": "GNOME", "asus": "ASUS", "php": "PHP", "amd": "AMD",
    "qnap": "QNAP", "nvidia": "NVIDIA", "f5": "F5", "zte": "ZTE", "nec": "NEC", "lg": "LG",
    "sonicwall": "SonicWall", "solarwinds": "SolarWinds", "progress": "Progress",
    "wordpress": "WordPress", "github": "GitHub", "gitlab": "GitLab", "eclipse": "Eclipse",
}

# 製品: 識別子まるごとで引く（アンダースコアは空白にして照合）
PRODUCTS = {
    "macos": "macOS", "mac os x": "Mac OS X", "iphone os": "iOS", "ipados": "iPadOS",
    "watchos": "watchOS", "visionos": "visionOS", "tvos": "tvOS", "xcode": "Xcode",
    "ak-sm 800a firmware": "AK-SM 800A Firmware", "arubaos-switch": "ArubaOS-Switch",
    "yt-dlp": "yt-dlp", "virtio-win": "virtio-win", "cri-o": "CRI-O", "pan-os": "PAN-OS",
    "big-ip": "BIG-IP", "nx-os": "NX-OS", "ez-back system": "EZ-Back System",
    "jasperreports io": "JasperReports IO", "3scale api management platform": "3scale API Management Platform",
}

# 語: 空白で区切った1語、または - . / で区切った部分ごとに引く
WORDS = {w.lower(): w for w in """
.NET Node.js X.Org cryptography.io drfec.sys tosrfec.sys
AI API AIX AMQ AUS AWS ADC BI CLI CMS CRM DBA DNS DHCP ELS ERP EUS FIN FTP GUI GPU HCI HCM HDD HTTP HTTPS
IBM III IO IP IQ JDK JRE JSON LDAP LTS MCAD MSSQL NAS NFV ODBC OS PDF PHP PLM PRTL SAP SDK SMB SQL SSH SSL
SSM SSO TLS TUS UCS UI USB VIOS VM VPN WAF WP XE XML XR ZFS IOS QTS QNAP MONAI TYPO3 S4CORE REDCap
DoS IoT IPv6 x64 x86 k8s Log4j Neo4j Win32 ssh2 c2patool M2Crypto
FFmpeg MySQL MariaDB PostgreSQL SQLite MongoDB GraalVM JavaFX JavaScript TypeScript jQuery
TeamCity JetBrains ToolJet ImageMagick MiniDVBLinux MiCollab MediaTek NetApp OSGeo VMware
OpenSSL OpenSSH OpenBSD OpenEMR OpenEXR OpenAM OpenShift OpenStack OpenVPN OpenLDAP openSUSE
SharePoint OneNote OneDrive PowerPoint PowerShell KeyVault DevOps GitHub GitLab WordPress phpMyAdmin
JBoss WildFly CodeReady OptaPlanner HawtIO ONTAP SolidFire OnCommand NetWeaver BusinessObjects
PeopleSoft VirtualBox OPatch iSetup iSupport vRealize vCenter vSphere ESXi NetScaler SonicWall
FortiOS FortiGate FortiManager FortiAnalyzer FortiWeb FortiProxy FortiClient
GeoServer GeoTools GeoNetwork JasperReports VeraCrypt GnuTLS GLib glibc libssh libsoup libarchive libkcapi
aiohttp rclone rsyslog virtualenv brotlicffi rubyipmi UnrealIRCd FreeRDP LiteLLM SunEditor SaltStack
SSSD LinuxONE SpeedBit IDRIX BACnet SysReturn eRecoveryRX GreenGuard AntiCSRF BeeStation DiskStation N-able NGINX
""".split()}

SMALL = {"for", "of", "and", "the", "to", "in", "on", "with"}  # 先頭以外では小文字のままにする
MODEL = re.compile(r"[a-z]{1,3}\d+[a-z]{0,2}|\d+[a-z]{1,2}\d*")  # 型番や版（mt6813、h300s、24h2、5g）


def _word(w):
    if w in WORDS:
        return WORDS[w]
    m = re.fullmatch(r"(\d+)kw", w)
    if m:
        return m.group(1) + "kW"
    if MODEL.fullmatch(w):
        return w.upper()
    return w[:1].upper() + w[1:]


def _token(t, first):
    if t in WORDS:
        return WORDS[t]
    if t in SMALL and not first:
        return t
    return "".join(p if p in "-./" else _word(p) for p in re.split(r"([-./])", t))


def pretty(raw, table):
    """CPEの識別子（小文字、語の区切りはアンダースコア）を表示名にする。"""
    s = re.sub(r"\\(.)", r"\1", raw).replace("_", " ").strip().lower()
    if s in table:
        return table[s]
    if s.startswith("apache-airflow-providers-"):  # パッケージ名はそのまま
        return s
    return " ".join(_token(t, i == 0) for i, t in enumerate(s.split()))


def normalize(p):
    """製品の辞書を上の形にそろえる。識別子を持たない古い保存データは、表示名から識別子を戻す
    （以前は識別子の先頭を大文字にしただけだったので、小文字にすれば戻る）。"""
    cv = p.get("cpe_vendor") or p["vendor"].lower().replace(" ", "_")
    cp = p.get("cpe_product") or p["product"].lower().replace(" ", "_")
    return {"vendor": pretty(cv, VENDORS), "product": pretty(cp, PRODUCTS),
            "cpe_vendor": cv, "cpe_product": cp}


def raw_text(p):
    """識別子を「開発元 製品」の小文字の文字列にしたもの。URL、アイコンの種類の判定に使う。"""
    if p.get("cpe_vendor") and p.get("cpe_product"):
        return f'{p["cpe_vendor"]} {p["cpe_product"]}'.replace("_", " ")
    return f'{p["vendor"]} {p["product"]}'.lower()


def search_text(p):
    """絞り込みや通知の照合に使う文字列。表示名と識別子の両方を入れる
    （「Red Hat」でも「redhat」でも当たるようにする）。"""
    return f'{p["vendor"]} {p["product"]} {raw_text(p)}'
