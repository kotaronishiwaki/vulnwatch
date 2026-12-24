# 脆弱性ウォッチ（試作）

公的データベースの脆弱性情報を1時間ごとに取得し、AIで日本語に要約して、
続報は同じページに追記する静的サイトの一式です。

## 仕組み

    取得 (NVD / CISA KEV / JVN iPedia / EPSS)
      → 統合と追記判定 (1つのCVE = 1ファイル = 1ページ)
      → AI要約 + 数値の機械照合
      → 静的サイト生成 (public/)
      → SNS投稿・有料メール通知

| ファイル | 役割 |
|---|---|
| `run.py` | 1回分の更新を実行 |
| `pipeline/sources.py` | 取得と正規化 |
| `pipeline/store.py` | 保存、同一件の統合、更新履歴の追記文の生成 |
| `pipeline/summarize.py` | AI要約と事実照合、定型文への切り替え |
| `pipeline/build.py` | サイト生成（記事、製品別、日別、月別、検索、「自分の製品」、RSS、サイトマップ、共有画像） |
| `pipeline/aifeed.py` | AIに読ませる出力（`llms.txt`、`api/vulns.jsonl`、`api/recent.md`）。使い方の案内は `ai.html` |
| `pipeline/notify.py` | Bluesky / X への投稿（1日1回の前日のまとめと、悪用確認済みの件）、購読者へのメール |
| `static/app.js` | 一覧の絞り込み、サイト全体の検索（`search.json` を読む）、「自分の製品」（登録はブラウザ内に保存） |
| `functions/feed.js` | 自分専用のRSS（`/feed?watch=製品名,…`）。Cloudflare Pages Functions で動き、`feed-index.txt` を読んで絞り込む |
| `pipeline/affected.py` | 保存済みの件に、影響するバージョンの範囲（NVD）を少しずつ足す |
| `pipeline/paidapi.py` | AIエージェント向けの有料API（x402）が読むデータ（`api/v1/meta.json`、`index.txt`、`affected.txt`、`d/番号.jsonl`） |
| `functions/api/v1/[[path]].js` | 有料API（依存ファイルの照合、バージョン照合、変化の取得、検索、1件の記録）。x402 v2 で支払いを受けてからJSONを返す |
| `functions/mcp.js` | MCP サーバー（`POST /mcp`、Streamable HTTP、無料・認証なし）。道具は `search_vulnerabilities` と `get_vulnerability`。有料APIと同じ索引を読み、バージョンの範囲は外して返す |
| `pipeline/osv.py` | 有料APIの依存ファイルの照合に使う、パッケージごとの影響範囲。OSV の一括データ（GitHub Advisory Database、PyPI Advisory Database）から、掲載中の CVE の分だけを `data/osv.json` に取り込み、`api/v1/pkgs.txt` と `deps.json` を作る |
| `functions/api/deps.js` | 依存ファイルの照合の部品（ロックファイルの読み取りと照合）。有料APIの `/api/v1/deps` が使う。ここ自体は窓口を持たない（`/api/deps` は 404） |
| `tests/deps.test.mjs` | 依存ファイルの照合と、有料の道筋（`/api/v1/deps`）の試験（`node --test tests/deps.test.mjs`、ネットワーク不要。支払いは模擬） |
| `config.json` | サイト名、掲載基準、広告、紹介リンク、決済リンク |
| `.github/workflows/update.yml` | 毎時の自動実行と公開 |

## まず手元で試す

    FIXTURES=fixtures/run1 NOW=2099-01-10T06:00:00+00:00 python run.py --config config.demo.json
    FIXTURES=fixtures/run2 NOW=2099-01-10T10:00:00+00:00 python run.py --config config.demo.json

2回目で CVE-2099-0002 に追記が入ります。`public/index.html` を開いて確認できます。
（fixtures の製品名とCVE番号は架空です。試したあとは `data/` を消してください。）

## 本番にする手順

1. GitHubにリポジトリを作ってこの一式を置く。**公開リポジトリ**ならActionsの実行時間は無料。
   非公開だと毎時実行で無料枠（月2,000分）に近づきます。
2. Cloudflare Pages でプロジェクトを作り（Direct Upload）、独自ドメインを付ける。
3. `config.json` の `site_name` と `site_url` を書き換える。
4. リポジトリの Settings → Secrets に登録:
   - 必須: `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`（Variables に `CF_PAGES_PROJECT`）
   - AI要約: `ANTHROPIC_API_KEY`（無いと定型文の要約になります）
   - 推奨: `NVD_API_KEY`（無料。無いと取得が遅い）
   - 拡散: `BSKY_HANDLE`, `BSKY_APP_PASSWORD` / `X_API_KEY`, `X_API_SECRET`, `X_ACCESS_TOKEN`, `X_ACCESS_SECRET`
   - 有料通知: `SUBSCRIBERS_JSON`, `SMTP_HOST`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`
5. Actions タブから `update` を手動で1回実行する。以後は毎時7分に動きます。

## 検索エンジン向けの設定（config.json）

- `description`: トップページの説明文（検索結果に出る文）。無ければ `tagline` を使います。
- `google_site_verification`: Search Console の所有権確認用の値。
- `indexnow_key`: IndexNow（Bing などへの更新通知）の鍵。サイト直下に `鍵.txt` として公開され、
  公開のあとに `indexnow.py` が新着と追記のあったページのURLを送ります。秘密の値ではありません。
  空にすると送りません。Google は IndexNow に対応していないため、Google 向けはサイトマップです。
- 記事、日別、月別、製品別のページには、パンくずの構造化データ（`BreadcrumbList`）が入ります。

## 収益の設定（config.json）

- **広告**: `ads.adsense_client` と各 `slot_*` を入れると一覧と記事下に表示。
- **紹介リンク**: `affiliate` に、製品名のキーワード（`match`）とリンクを登録。
  一致した記事にだけ「PR」表示つきで出ます。`default: true` は一致が無いときの既定。
- **有料メール通知**: 初期状態では非表示です。出すときは `alerts.enabled` を `true` にし、
  Stripe の Payment Link を `payments.alert_link` に入れる。
  購読者は `SUBSCRIBERS_JSON` に `[{"email":"…","watch":["wordpress"],"min_cvss":7.0}]` の形で登録。
- **スポンサー枠**: 初期状態では非表示です。出すときに `sponsor.enabled` を `true` にし、
  `payments.sponsor_link` を入れます。掲載する社名は `sponsor` に記入。
- **特定商取引法に基づく表記**: 有料のもの（メール通知、スポンサー枠、有料API）を1つでも有効にすると、
  `tokushoho.html` が作られ、フッターからリンクされます。事業者の情報は `legal`（`seller` 販売事業者、
  `manager` 運営責任者、`address` 所在地、`phone` 電話番号、`email`）に入れます。価格や支払方法の行は、
  有効にしているものから自動で作ります。`address` と `phone` を空にすると「請求をいただければ、遅滞なく
  開示します」と表示します。`seller` か `email` が空のまま販売を始めると、実行ログに警告が出ます。

## AIエージェント向けの有料API（x402）

AIエージェントが、登録もAPIキーも無しに、1回ごとに USDC で支払ってデータを取れるAPIです。
初期状態では無効で、`config.json` の `x402.enabled` を `true` にし、`x402.pay_to` に受け取り用の
ウォレットのアドレスを入れると、次の実行から有効になります。無料のデータ（`llms.txt`、`api/vulns.jsonl`、
`api/recent.md`）はそのままです。

| URL | 内容 |
|---|---|
| `/api/v1` | 使い方と支払いの条件（無料） |
| `/api/v1/deps`（POST、本文に依存ファイル。`?file=package-lock.json`） | 依存ファイルの照合。影響のある依存だけを修正版つきで返す。`?ecosystem=npm&pkg=名前@版,…`（GET）でもよい。どの依存にも掲載中の件が無ければ無料。下の「依存ファイルの照合」を参照 |
| `/api/v1/check?pkg=nginx@1.24.0,openssl@3.0.1` | バージョン照合。その版が影響を受けるかを判定する。1回で20組まで |
| `/api/v1/changes?since=日時` | その日時より後に追加・変更された件。`&only=kev`、`&limit`（最大50）、`&offset`。変化が無ければ無料 |
| `/api/v1/search?q=nginx,redis` | 名前のどれかに関係しそうな件。`&min=9`、`&only=kev`、`&limit=10`（最大25）。`q` を省くと新しい順 |
| `/api/v1/cve/CVE番号` | 1件の記録 |

有料だけの価値は、影響するバージョンの範囲です（NVD のCPEの照合条件。無料のデータには入れない）。

- **バージョン照合**: 名前は製品の識別子（CPEの形。`nginx`、`log4j`、`http_server`）か `開発元:製品`。空白やハイフンは
  `_` に直しても探す。答えは `affected`（該当。当たった範囲と、修正された版 `fixed_in` を付ける）、`not_affected`
  （載せている件には該当なし）、`undetermined`（範囲がまだ無い、または版を比べられない）、`unknown_product`。
  どの名前も製品に当たらなければ、支払いを求めずに 404 を返す。
- 版の比較は、数字と英字のかたまりごと（`1.10 > 1.9`、`1.0-rc1 < 1.0`、`1.1.1a > 1.1.1`）。関数の `vcmp()`。
- 範囲は取得のたびに保存する（`facts.affected`）。保存を始める前の件には無いので、`pipeline/affected.py` が
  1回の実行で250件ずつ（`filters.affected_backfill`）NVD から取り直す。追記も更新日時も変えない。
  行き渡るまでは、範囲の無い件が `undetermined` になる。進み具合は実行ログの `バージョンの範囲: …（残り ○件）` と、
  `/api/v1` の `items_with_version_ranges` で分かる。

流れ（x402 v2）: 支払いの無い要求には 402 と `PAYMENT-REQUIRED` ヘッダーを返す → 相手が署名して
`PAYMENT-SIGNATURE` ヘッダーを付けて取り直す → facilitator（`x402.facilitator`）の `/verify` で確かめ、
`/settle` で送金を確定させてから、データと `PAYMENT-RESPONSE` ヘッダーを返す。
誤った指定（400）や掲載していない番号（404）には、支払いを求めません。こちらは秘密鍵を持ちません。

支払いが確定した呼び出しは記録できます（`x402.log_calls`）。残すのは、日時、道筋、指定の内容、支払ったウォレットのアドレス、
取引の番号、クライアントの名乗り（User-Agent）で、IPアドレスは残しません。1年で自動的に消えます。
保存先は Cloudflare の KV で、Pages のプロジェクトの「設定 → バインディング」に、変数名 `PAID_LOG` で KV の名前空間を結び付けます
（結び付けが無ければ、何も記録せずに今までどおり動きます）。記録は Cloudflare の画面の「Workers KV」で読めます。
キーは `pay:日時:取引の番号の先頭` で、日時の順に並びます。記録する内容を変えるときは、プライバシーポリシーも直します。

`x402` の設定:

- `price`: 1回の料金（USDC）。`network`: チェーン（CAIP-2 の形。`eip155:84532` は Base Sepolia、`eip155:8453` は Base）
- `asset`, `asset_name`, `asset_version`, `asset_decimals`: 受け取る通貨のコントラクトと、署名に使う名前・版・小数の桁数
- `facilitator`: 検証と確定を任せる先。既定の `https://x402.org/facilitator` は**テストネット専用**
- `max_items`: 検索の対象にする件数（悪用確認済みの件と、更新の新しい件）。無料枠の処理時間に収めるため 5,000 件

本番のチェーン（Base）で受け取るときの値（USDC の名前と版は、チェーン上のコントラクトで確認済み）:

    "network": "eip155:8453",
    "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    "asset_name": "USD Coin",
    "asset_version": "2",
    "facilitator": "https://api.cdp.coinbase.com/platform/v2/x402"

Coinbase（CDP）の facilitator はAPIキーでの認証が要ります。CDP のポータルで Secret API Key（署名方式は
Ed25519、権限はすべて None）を作り、Cloudflare Pages のプロジェクトの「変数とシークレット」に
`CDP_API_KEY_ID` と `CDP_API_KEY_SECRET` をシークレットとして登録します（リポジトリには入れない）。
関数は、facilitator が `api.cdp.coinbase.com` のときだけ、このキーで2分間有効のトークンを作って付けます。
CDP は Base Sepolia にも対応しているので、テストネットのまま認証だけ先に確かめられます。
料金は毎月1,000件まで無料、以降は1件 $0.001。認証の要らない facilitator ならURLの変更だけで動きます。
有料で提供を始める前に、`legal` に事業者の情報を入れてください（上の「収益の設定」を参照）。

x402 の一覧（Bazaar。支払えるエージェントがAPIを探す場所）に載せるための説明も、402 の応答に付けています
（`extensions.bazaar`。呼び方、応答の見本、サービス名、タグ、アイコン）。載るのは、CDP の facilitator 経由で
実際の支払いが1回確定したあとで、道筋（`/api/v1/check`、`/api/v1/changes`、`/api/v1/search`、`/api/v1/cve/:id`）ごとに1回ずつ要ります。
30日間支払いが無いと一覧から外れます。応答の形は、CDP の検査の窓口で確かめられます（APIキー不要）:

    curl -X POST https://api.cdp.coinbase.com/platform/v2/x402/validate -H "Content-Type: application/json" \
      -d '{"resource":"https://zeijaku.com/api/v1/search","method":"GET"}'

自分で実際に支払って確かめる: `tools/x402-pay/` に、MetaMask で署名して1回ぶんを支払う試験用のページがあります
（サイトには公開しない）。MetaMask は `file://` のページでは動かないので、手元で配信して開きます。

    python -m http.server 8765 --bind 127.0.0.1 --directory tools/x402-pay

`http://localhost:8765/` を開き、支払い用のアカウント（受け取り用とは別）をつないで、窓口を選んで支払います。
USDC 以外、0.1 USDC を超える金額、案内（`/api/v1`）と違う受け取り先を求められたときは、支払いません。

手元で試す: `npx wrangler@4 pages dev public`（リポジトリ直下で実行）で `/api/v1` が動きます。
試したあとは、できた `.wrangler/` を消してください。

## 依存ファイルの照合（有料APIの /api/v1/deps）

ロックファイルを受け取り、インストールされている版が、このサイトに掲載中の脆弱性の影響範囲に入る依存だけを返します。
有料API（x402）の道筋の1つで、料金と支払いの流れは他の道筋と同じです（支払いの無い要求には 402）。

    curl --data-binary @package-lock.json "https://zeijaku.com/api/v1/deps?file=package-lock.json"
    curl -H "Content-Type: application/json" -d '{"ecosystem":"npm","packages":["vite@7.3.6"]}' https://zeijaku.com/api/v1/deps
    curl "https://zeijaku.com/api/v1/deps?ecosystem=npm&pkg=vite@7.3.6,lodash@4.17.20"

- 読めるファイル: package-lock.json / npm-shrinkwrap.json（v1〜v3）、pnpm-lock.yaml（v5〜v9）、yarn.lock（v1 と Berry）、requirements.txt（`==` で固定した行だけ）、Pipfile.lock、poetry.lock、uv.lock、composer.lock。package.json は固定した版だけを見る
- 返すもの: `packages`（パッケージと版ごとのまとめ。当たった CVE、悪用確認、最大の CVSS、上げる先 `upgrade_to`）、`affected`（1件ずつ。当たった範囲 `matched_range` と修正版 `fixed_in`、記事のURL）、`needs_review`（範囲から判断できない件）、`skipped`（固定されていない、git から入れたなど、調べなかったもの）
- 料金を取るとき: 送られた依存のうち1つでも、名前が掲載中の件に出てくるとき（`summary.listed_packages` が1以上）。版が当たらず `affected` が空でも有料。402 か 200 かで版の当たり外れが分かると、支払わずに照合できてしまうため
- 無料で答えるとき: どの依存の名前も掲載中の件に出てこない（200、`"charged": false`）、ファイルが読めない・指定が誤り（400）、大きすぎる（413）
- 範囲の出どころ: OSV（https://osv.dev）の一括データ `https://osv-vulnerabilities.storage.googleapis.com/<エコシステム>/all.zip` のうち、GitHub Advisory Database（`GHSA-`）と PyPI Advisory Database（`PYSEC-`）の記録だけ（どちらも CC-BY 4.0 で、商用でも使える。出典は編集方針のページと「AIで使う」ページ、応答の `source` に出す）。悪性パッケージの `MAL-` などは使わない
- 範囲は NVD の範囲（`facts.affected`、CPE の製品名。`/api/v1/check` が使う）とは別に持つ。npm や PyPI のパッケージ名は CPE の製品名と合わないことが多いため
- 取り込むのは、掲載中の CVE に当たる記録だけ（2026-12-20 時点で 266件の CVE、160パッケージ、294行）。`data/osv.json` に保存し、`deps.refresh_hours`（既定6時間）ごとに取り直す。npm の all.zip は 200MB を超えるので、毎時は取らない。取れなかったエコシステムは前回の結果を使い続ける
- 止めるときは `config.json` の `deps.enabled` を false にする。索引を作らなくなり、`/api/v1/deps` は 404 になり、案内（`/api/v1`）からも消える。有料API全体（`x402.enabled`）を止めたときも動かない
- 呼び出しの記録（`x402.log_calls`）に残すのは、ファイルの種類、エコシステム、調べた依存の数だけ（GET のときは `pkg` の指定も）。POST された依存ファイルの中身は保存も記録もしない
- x402 の一覧（Bazaar）には、GET の形（`ecosystem` と `pkg`）で載せる。見本は `api/v1/deps.json` の `example`（実際に該当する組み合わせを `osv.write()` が選ぶ）
- 照合の対象はこのサイトの掲載基準（CVSS 7.0以上、または悪用確認済み）のままで、掲載を始めた 2026年11月より前の件はほとんど入っていない。「該当なし」は「安全」ではない。応答の `coverage` にもそう書いてある
- 無料枠は1回の処理時間が短い。手元の計測では 360KB の package-lock.json で数ミリ秒（初回は 15ms 前後）。数MB の大きなファイルは時間切れになるおそれがある（上限は 5MB、依存 2万個）

手元で試す:

    node --test tests/deps.test.mjs
    npx wrangler@4 pages dev public    # リポジトリ直下で。run.py で public/ を作ってから

## メール通知を試す

文面だけ確認（送信しない）:

    python alert_test.py --to you@example.com --watch wordpress

`alert_preview.eml` に保存されるので、メールソフトで開いて見た目も確認できます。

自分宛てに実際に送る（件名に【テスト】が付きます）:

    export SMTP_HOST=smtp.example.com SMTP_USER=… SMTP_PASS=… SMTP_FROM=alerts@example.com
    python alert_test.py --to you@example.com --watch wordpress

587番ポートのサーバーなら `SMTP_SECURITY=starttls` を追加します（既定は465番のSSL）。

GitHub上から送る: Actions → update → Run workflow で、送り先と製品名を入力して実行。

購読者ごとの届き方を確認（送信しない）:

    python alert_test.py --subscribers

手元では `subscribers.json`（Gitには入りません）に購読者を書いて試せます。

## 確認できていること / いないこと

確認済み（サンプルデータで実行）:
- 新着の掲載、続報の追記、変化が無いときに追記が増えないこと
- AI要約のうち、出典に無い数値を含むものが不採用になること
- メール通知の作成と送信（手元に立てた試験用メールサーバーで受信を確認）
- スマホ幅（390px）とPC幅で横スクロールが出ないこと

未確認（この環境からは外部に接続できないため）:
- NVD / KEV / JVN / EPSS への実際の接続と、現在の応答形式との一致
- Anthropic API の実呼び出し、Bluesky / X への実投稿、実際のメールサービス経由の送信、Cloudflare への公開

初回の手動実行でログを見て、取得件数が0でないことを確かめてください。

## 既知の制約

- 購読者の登録は手作業です（Stripeの決済通知から `SUBSCRIBERS_JSON` へ自動反映する処理は未実装）。
- 製品名はCPEという識別子（`apple:macos` など）から作ります。本来の表記（macOS）への直し方は `pipeline/names.py` の表にあり、表に無い製品は語の先頭を大文字にするだけなので、不自然な表記が残ることがあります。見つけたら表に足してください。
- CVSSがまだ付いていない新しいCVEは、スコアが7.0以上になるかKEVに載るまで掲載されません（JVNにだけ載った件は `data/` に保存され、基準を満たした時点で掲載されます）。
- Cloudflare Pages は1回の公開が2万ファイルまでです。記事ページは、悪用確認済みの件と更新の新しい12,000件まで、製品ページは3,000製品までに絞ります（`config.json` の `filters.max_pages` / `filters.max_product_pages` で変更可）。外れた記事も `data/` には残り、開くと404の案内ページが出ます。実行ログの `公開するファイル ○個` で現在の数が分かります。
- 外へ出すURL（canonical、サイトマップ、RSS、SNS、メール）は `.html` を付けない形です。Cloudflare Pages が `.html` つきのURLを拡張子なしへ転送するためです。
- GitHub Actionsの定時実行は混雑時に数分〜数十分遅れることがあります。
- 各取得元の利用条件（特にJVN iPediaの商用利用と、Xの投稿APIの料金・回数）は公開前に確認してください。
