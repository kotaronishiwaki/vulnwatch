# vulnwatch（脆弱性ウォッチ）作業メモ

公的データベースの脆弱性情報を毎時取得し、AIで日本語に要約して、続報は同じページに追記する静的サイト。
公開先: https://zeijaku.com/ （GitHub Actions → Cloudflare Pages。独自ドメインは 2026-12-04 に設定。以前のURLは https://vulnwatch.pages.dev/ で、Pages のプロジェクト名は `vulnwatch` のまま）。仕組みと設定は README.md を参照。

## 作業時の決まり

- GitHub Actions が毎時7分に `data/` を main へ自動コミットする。プッシュの前に必ず `git pull --rebase`。
- `data/` は手で編集しない。`public/` は生成物（Git管理外）。
- APIキーやトークン、購読者のメールアドレスはリポジトリに入れない（GitHubのSecretsに置く）。関数（`functions/`）が使うキーは Cloudflare Pages の「変数とシークレット」に置く（CDP の `CDP_API_KEY_ID` / `CDP_API_KEY_SECRET`）。
- 記事の材料は一次情報（NVD / CISA KEV / JVN iPedia / EPSS）だけ。他サイトの記事は使わない。
- 追記の文面は `pipeline/store.py` の差分から機械的に作る。AIに書かせない。
- 日別・月別の「悪用確認」の件数は、掲載した日ではなく、悪用確認になった日（日本時間）に数える（`build.kev_by_day()`）。その日時は `store.kev_at()` が追記の履歴から `store.KEV_NOTE` の文で探すので、この文を変えるときは保存済みの追記と合わなくなることに注意する。
- 外へ出すURLは `store.public_url()` で作る（`.html` を付けない）。サイト内のリンクは `.html` のまま。
- 公開は2万ファイルまで。ページを増やす変更をするときは `build.keep_pages()` の上限と実行ログの `公開するファイル ○個` を確認する。
- `functions/` は Cloudflare Pages Functions（公開時に wrangler がリポジトリ直下から読む）。無料枠は1回の処理時間が短いので、`feed-index.txt` を大きくしない（`filters.max_feed`）。
- 有料API（x402、`functions/api/v1/[[path]].js`）のデータは `pipeline/paidapi.py` が `api/v1/` に作る。`/api/v1/` 以下は Functions が先に受けるので外から直接は取れないが、関数の公開に失敗すると丸見えになるので、公開後に `/api/v1/index.txt` が 404 になることを確かめる。索引（`index.txt`、`affected.txt`）を大きくしない（`x402.max_items`）。支払いの検証と確定は facilitator に任せ、確定（`/settle`）が成功する前にデータを返さない。影響するバージョンの範囲（`facts.affected`）は有料だけの価値なので、無料のデータ（`aifeed.py`）に入れない。
- MCP サーバー（`functions/mcp.js`、`POST /mcp`）は無料で、有料APIと同じ索引（`api/v1/`）を読む。`x402.enabled` を false にすると、ここも「データがありません」と答える。返す記録からは `affected` を必ず外す（`free()`）。道具を足すときも、バージョン照合と変化の取得（有料だけの価値）は入れない。道具の説明や結果に、有料APIなどの宣伝を入れない。
- プライバシーポリシー（`privacy.html`、`build.privacy_page()`）には、実際に動いているものだけを書く。保存するものを増やす、計測や広告を足す、メール通知を始めるなど、利用者の情報の扱いが変わる変更をするときは、このページも直す（有料API、メール通知、広告の項目は、有効なときだけ出る）。
- スライドと共有用画像の背景は `assets/bg/種類.jpg` があればそれを使い、無ければ `pipeline/thumb.py` が模様を描く（置き方は `assets/bg/README.md`）。画像に文字は入れない。実行のたびに画像生成のAPIを呼ばない。
- AI要約は `pipeline/summarize.py` の `verify()` で数値照合を通ったものだけ載せる。この照合を弱めない。
- 開発元と製品名の表記は `pipeline/names.py` の表で直す（CPEの識別子 `apple:macos` → `Apple macOS`）。表記がおかしい製品を見つけたら表に足す。保存済みの件にも次の実行で反映される。製品ページのURL、アイコンの種類は識別子（`cpe_vendor` / `cpe_product`）から作るので、表記を直してもURLは変わらない。

## 手元での確認（ネットワーク不要）

    FIXTURES=fixtures/run1 NOW=2099-01-10T06:00:00+00:00 python run.py --config config.demo.json --data /tmp/vw/data --out /tmp/vw/public --no-notify
    FIXTURES=fixtures/run2 NOW=2099-01-10T10:00:00+00:00 python run.py --config config.demo.json --data /tmp/vw/data --out /tmp/vw/public --no-notify

2回目で CVE-2099-0002 に追記が入り、CVE-2099-0003 のAI要約が不採用になれば正常。
本番の `data/` を汚さないよう、試験では必ず `--data` を別の場所にする。

## 現在の状態（2026-11-25）

- 取得、追記、サイト生成、Cloudflareへの公開: 本番で動作確認済み
- 掲載基準: CVSS 7.0以上、または悪用確認済み（`store.visible()`）
- AI要約: 本番で動作中（2026-11-25 15時UTCの実行から）。1回40件ずつ処理。2026-12-04 時点で掲載 4,140件のうち 4,037件がAI要約、定型文のままは 103件（うち 60件は順番待ち）
- SNS投稿: Bluesky は本番で投稿中（2026-12-04 に確認）。X は未設定。Bluesky にはリンクカード（題、説明、画像）を付けて送る（2026-12-04 に追加。画像は `public/og/` の共有用画像で、日別ページ用は `og/d-日付.jpg`、新しい31日ぶん。模擬の通信で確認済み、本番の投稿での見え方は未確認）。投稿するのは、日本時間8時以降の最初の実行で出す前日のまとめ（`/d/日付` を紹介、`social.daily_hour_jst`）と、悪用確認済みの件の新着・追記だけ（2026-12-03 に変更。Xの投稿数の枠に収めるため）
- メール通知の実送信: 未設定・未確認
- AI向けの出力（`llms.txt`、`api/vulns.jsonl`、`api/recent.md`、案内ページ `ai.html`）: 手元の生成で確認済み。公開後の応答ヘッダー（`_headers`）は未確認
- 検索エンジン向け: トップの説明文（`description`）、パンくずの構造化データ、IndexNow の通知（`indexnow.py`、公開の後に実行）を 2026-12-02 に追加。本番での送信も確認済み（2026-12-04 の実行ログで `[info] IndexNow: 88件のURLを通知（応答 200）`。新ドメインでの初回は 202）
- Search Console でサイトマップが「読み込めませんでした」のまま（2026-12-03 時点）。XML版、`?v=2` 付き、テキスト版（切り分け用に一時的に公開し、削除済み）のどれも同じ結果。クロールの統計情報では 11/25 に18件、11/28 に1件の取得があっただけで、Google がほとんど見に来ていない。ファイルは正常に配信され、URL検査の「公開URLをテスト」も成功するので、形式やサイト側の不備ではなく Google 側の処理待ちと判断。送り直しはせず、「クロールの統計情報」と「ページ」レポートで様子を見る
- 独自ドメイン: `zeijaku.com`（お名前.com で取得、DNS は Cloudflare）。2026-12-04 に切り替え、正規URL・サイトマップ・RSS が新ドメインになったことを確認済み。旧URL `vulnwatch.pages.dev` は Cloudflare の一括リダイレクトで同じパスへ 301 転送（確認済み。確認用の `xxxx.vulnwatch.pages.dev` は転送しない）。Search Console には `zeijaku.com` をドメインの種類で登録（サイトマップは `https://zeijaku.com/sitemap.xml` と全部書いて送る。2026-12-04 に送信済み、読み込みの結果は未確認）
- アクセス解析: Cloudflare Web Analytics。計測用のタグは Cloudflare Pages が公開時に自動で入れる（リポジトリには無い）。`zeijaku.com` の閲覧は、ダッシュボードの「vulnwatch.pages.dev +1」の枠に数えられる（設定されたホスト名が `vulnwatch.pages.dev, zeijaku.com`。2026-12-06 に確認）。別にある「zeijaku.com」（自動セットアップ）の枠は使われず 0 のままで、異常ではない
- JVN iPedia: サービス全体が停止中で、記事ページがすべて Not Found（2026-12-04 に確認。JVN の告知では再開は12月中旬の見込み。RSSだけ暫定で配信されているので取得は続いている）。開けない間は、出典のJVNをリンクにせず注記を出す（`sources.jvn_pages_up()` が毎回1ページだけ見に行って判定。再開すれば自動でリンクに戻る。実行ログに `[info] JVN iPedia の記事ページが開けないため…` が出る）
- AIエージェント向けの有料API（x402 v2）: 2026-12-16 に実装し、同日に Base 本番で販売を開始（1回 0.01 USDC、facilitator は Coinbase の CDP。受け取り先 `pay_to` は MetaMask で作った専用のアドレス）。止めるときは `config.json` の `x402.enabled` を false にする。先にテストネット（Base Sepolia）で試した結果: 本番の `https://zeijaku.com/api/v1/search` で、試験用の買い手から 0.01 USDC（テスト用）の支払いが確定し、データが返ることを確認済み（402 → 署名 → 200、受け取り先の残高が 0 → 0.01）。同じ支払いの使い回しは `invalid_exact_evm_nonce_already_used` で拒否される。`/api/v1/index.txt` などのデータは外から取れない（404）。本番用の facilitator は Coinbase（CDP）に決め、認証（`cdpToken()`）を 2026-12-16 に実装。APIキーは Cloudflare Pages のシークレットに登録済みで、テストネットのまま CDP 経由の支払いが本番のサイトで確定することを確認済み（2026-12-16 05:15 UTC）。同日に Base 本番（`eip155:8453`、USDC の署名用の名前は `USD Coin`。チェーン上のコントラクトで確認済み）へ切り替えて有効にした。本番では、残高の無い鍵で署名した支払いが `insufficient_funds`、署名を壊したものが `invalid_exact_evm_payload_signature` で 402 になることを確認済み（CDP の本番での認証と、支払いの条件は合っている）。本物の USDC での支払いの確定も確認済み（2026-12-16 15時UTC。試験用ページ `tools/x402-pay/` から MetaMask で、4つの道筋に 0.01 USDC ずつ。受け取り先の残高が 0 → 0.04）。x402 の一覧（Bazaar）に載せるための説明（`extensions.bazaar`、関数の `bazaar()`、見本は `paidapi.example()`）を 2026-12-16 に追加。載るには CDP 経由の実際の支払いが道筋ごとに1回要る。4つの道筋（`check`、`changes`、`search`、`cve/番号`）とも登録済み（2026-12-16。CDP の検査窓口 `POST https://api.cdp.coinbase.com/platform/v2/x402/validate` の `index.active` が true。30日支払いが無いと外れる。`https://agentic.market/` での見え方は 2026-12-17 に画面で確認: 名前、アイコン、4つの道筋、1回 $0.01、道筋ごとの説明とタグが出ている。サービス全体の説明は Agentic Market 側の定型文のまま）。同日に、有料だけの価値としてバージョン照合（`/api/v1/check`）と変化の取得（`/api/v1/changes`）を追加。範囲は NVD のCPEの照合条件で、新しく取得する件には自動で入り、保存済みの件は `pipeline/affected.py` が毎時250件ずつ取り直す（GitHub の Secrets に `NVD_API_KEY` が要る。無いと20件ずつ。2026-12-16 14時UTCの実行で250件を確認、残り約9,100件。NVD が不調のときは3件続けて失敗した時点でその回を打ち切る。13時UTCの実行が 404 のやり直しで18分かかったため）
- 有料API（x402）の売れ行き: 2026-12-18 03時UTCの時点で、外からの購入は2回（2026-12-18 05:00 UTC に1者目から3回目があった。下の「呼び出しの記録」を参照。別々の2者、0.01 USDC ずつ。2026-12-16 15:10 UTC に `0xeda6…d776`、2026-12-17 13:18 UTC に `0xa1d1…1978`）。チェーン上の USDC の `Transfer` の記録を、受け取り先を宛先にして全部読んで確かめた。どれも x402 経由（`Transfer With Authorization`）。1者目は2日で約200か所に少額を払っている自動のプログラムで、どちらも、どの道筋を買ったかはチェーンからは分からない（Agentic Market の掲載ページに道筋ごとの回数が出る。2026-12-18 に `cve/:id` が「2 calls · 2 payers」）。残高は売上の合計と一致しない: 受け取り先のアドレスは持ち主が MetaMask で普通に使っていて、試験の入金（2026-12-16 に 0.01 × 4、2026-12-17 に 0.02 × 2）と、持ち主による出金（2026-12-17 13:42 UTC に 0.06）がある。売上を数えるときは残高ではなく、送り主が自分のアドレス（`0xe6e0…020d`）でない入金を数える。調べ方: 公開の接続先（`https://base-rpc.publicnode.com` が使えた。`mainnet.base.org` は続けて取ると回数制限で断られる）に `eth_getLogs` を1万ブロックずつ。Base は1秒に約5ブロック進むので、1日ぶんは約43万ブロック（2秒に1ブロックと見積もると範囲が足りず、0件に見える）
- MCP サーバー（`https://zeijaku.com/mcp`、無料・認証なし）: 2026-12-17 に実装し、同日に本番で動作を確認（接続の開始、道具の一覧、`search_vulnerabilities` で `nginx` の14件、応答に `affected` が無いこと、有料APIが今までどおり 402 / 404 であること）。手元では MCP 公式の検査用クライアント（inspector）からも呼べた。Claude Code からの接続も確認済み（2026-12-17。一時的な設定で1回だけ起動し、本番の `search_vulnerabilities` と `get_vulnerability` を呼べた。普段使うなら `claude mcp add --transport http zeijaku https://zeijaku.com/mcp`）。claude.ai のカスタムコネクタとしても接続でき、2つの道具が「読み取り専用ツール」、認証が「サインイン不要」と表示された（2026-12-17、画面で確認）。claude.ai のチャットでの実際の検索と、Cursor からの接続は未確認。有料APIとの棲み分け: `/mcp` は名前での検索と1件の取得だけで、範囲は付けない。バージョン照合（`check`）、変化の取得（`changes`）、範囲つきの記録は有料だけ。`/mcp` は x402 で支払えない道具（Claude、Cursor など）に知ってもらう入口。道具の説明、結果、接続時の説明には有料APIの案内を入れない（2026-12-17 に外した。Claude のディレクトリの審査基準に「道具の説明で製品やサービスを宣伝しない」とあるため。案内は「AIで使う」ページと `llms.txt` に残る）。検索は有料APIと同じ索引を見るので、無料の `api/vulns.jsonl` に無い件（30日より前に更新された悪用未確認の件）も返る。このままでよいと決めた（2026-12-17）。MCP の公式レジストリ（registry.modelcontextprotocol.io）に載せるための `server.json`（名前は `com.zeijaku/vulnerability-watch`）をリポジトリ直下に用意し、2026-12-17 12:05 UTC に版 1.0.0 を登録した（`https://registry.modelcontextprotocol.io/v0/servers?search=com.zeijaku` で `status` が `active`）。持ち主の証明は `zeijaku.com` の TXT レコード（`v=MCPv1; k=ed25519; p=…`。消さない）。登録用の道具と秘密鍵はリポジトリの外の `C:\Users\kotar\.mcp-registry\`（`mcp-publisher.exe`、`zeijaku-key.pem`）。レジストリを見て載せる他の一覧やアプリでの見え方は未確認
- プライバシーポリシー（`https://zeijaku.com/privacy`）と、「AIで使う」ページの MCP の説明（`https://zeijaku.com/ai#mcp`、日本語と英語）: 2026-12-17 に追加し、本番で確認済み（どちらも開ける、フッターとサイトマップに `/privacy` が入っている、`/mcp` の応答に有料APIの案内も `affected` も無い）。問い合わせ先のメールアドレスは Cloudflare が自動で難読化していて、JavaScript が動かない環境では `[email protected]` と見える（止めるなら Cloudflare の Scrape Shield → Email Address Obfuscation）
- Claude のディレクトリ（コネクタの一覧、申請は `https://claude.ai/directory/manage` の「新規送信」→ MCP connector）への申請: 2026-12-17 に送信し、同日に承認されて公開済み（「申請一覧」で 提出済み → 承認済み → 公開済み。一覧に出るまで最大1時間かかるとの表示で、一覧での見え方と、一覧から追加しての接続は未確認）。掲載の内容（説明、区分、リンクなど）を直すときは同じ画面から編集し、審査を通ってから反映される。道具の名前や説明、`/privacy`、`/ai#mcp` を変えるときは、掲載の内容と食い違わないようにする。区分は Development tools と Data & Analytics。要件は <https://claude.com/docs/connectors/building/submission> で確認した。入れる内容: Server URL `https://zeijaku.com/mcp`、名前 `Zeijaku Vulnerability Watch`、Documentation URL `https://zeijaku.com/ai#mcp`、Privacy policy URL `https://zeijaku.com/privacy`、アイコン `static/icon-192.png`、URL slug `zeijaku-vulnerability-watch`（公開後は変えられない）、会社名 `Globe Labo`、認証なし、読むだけ、自分のAPI。最後にある7つの同意は本人が読んで答える。公式レジストリ（登録済み）とは別の場所で、レジストリに載っただけではここには出ない
- Cloudflare のセキュリティの指摘（2026-12-18）: HSTS は Cloudflare の画面で有効にした（6か月、サブドメインにも適用、プリロードなし。`/` と `/mcp` の応答で確認済み）。`/.well-known/security.txt` はビルドで作る（連絡先は `config.json` の `legal.email`、期限は実行のたびに180日先）。Cloudflare の画面にある Security.txt の設定が有効だと、そちらが先に返ってビルドのものは見えない。Bot Fight モードと AI Labyrinth は有効にしない（`/mcp`、有料API、RSS などの自動アクセスが止められるおそれがあり、無料プランでは例外を作れない）
- 有料API（x402）の呼び出しの記録: 2026-12-18 に実装（`x402.log_calls`、関数の `callRecord()`）。支払いが確定した呼び出しだけ、日時、道筋、指定の内容、支払ったウォレットのアドレス、取引の番号、User-Agent、返した件数を Cloudflare の KV に残す（キーは `pay:日時:取引の番号の先頭`、1年で消える。IPアドレスは残さない）。Pages のプロジェクトに、変数名 `PAID_LOG` の KV の結び付けが要る（無ければ何も記録せず、今までどおり動く。記録に失敗しても応答は返す）。模擬の支払いで確認済み。本番でも確認済み（2026-12-18。結び付けは名前空間 `vulnwatch-paid-log`。05:00 UTC の外からの支払いが1件記録され、取引の番号がチェーンの入金と一致した）。記録は手元から `npx wrangler@4 kv key list --namespace-id 9751853432074e2ca53e369890bf3b2b --remote` と `kv key get "キー" …` で読める（wrangler はログイン済み。リポジトリの外のフォルダで実行する）。最初の記録: 買い手 `0xeda6…d776`（3回目の外からの購入）、道筋は `changes`、指定は `only=kev&since=2026-12-01T00:00:00Z`（一覧に出している例と同じ値）、User-Agent は `agentic-router/0.1 (+https://agenticrouter.io)`。例の値のまま呼んでいるので、中身を必要とした利用ではなく、一覧のサービスを巡回・中継する仕組みからの呼び出しとみられる。記録する内容を変えるときは、プライバシーポリシーの有料APIの項目も直す
- スポンサー枠: 非表示（`config.json` の `sponsor.enabled`）

## 残っている作業

1. 実行ログは `gh run view 番号 --log` で読める（2026-12-04 に gh を導入。この日のログでは掲載 4,140件、基準外で非掲載 756件、公開するファイル 5,317個、警告は Node.js 20 の非推奨だけ）
2. ワークフローの `actions/checkout@v4` と `actions/setup-python@v5` が Node.js 20 向けで非推奨の警告が出ている。動作はしているが、新しい版に上げる
3. メール通知を `alert_test.py` で試す（SMTPの設定が必要）
4. 決済（Stripe）から購読者一覧への自動反映を作る（現状は `SUBSCRIBERS_JSON` を手で更新）
5. 有料の販売（メール通知、スポンサー枠、有料API）を始めるときは、`config.json` の `legal`（事業者名とメールアドレス）が入っていることを確かめる。特定商取引法に基づく表記のページ（`tokushoho.html`、`build.legal_page()`）は、有料のものを1つでも有効にすると自動で作られ、フッターからリンクされる（2026-12-16 に追加。`legal` は記入済みで、所在地と電話番号は「請求があれば開示」の表示）
6. 広告、紹介リンクの設定
7. 有料API（x402）: 利用の様子は CDP のポータルと、受け取り先のアドレスの入金（basescan.org）で見る。x402 の一覧（Bazaar）は30日支払いが無いと外れるので、外れていたら試験用ページ（`tools/x402-pay/`、`python -m http.server 8765 --bind 127.0.0.1 --directory tools/x402-pay` で開く）から道筋ごとに1回支払う
8. MCP の公式レジストリの登録を直すとき（道具や説明を変えたとき）: Git Bash でリポジトリ直下から、`MCP_PRIVATE_KEY="$(openssl pkey -in ~/.mcp-registry/zeijaku-key.pem -noout -text | sed -n '/priv:/,/pub:/p' | sed '1d;$d' | tr -d ' :\n')" ~/.mcp-registry/mcp-publisher.exe login dns --domain zeijaku.com` → `~/.mcp-registry/mcp-publisher.exe validate` → `publish`（ログインは5分で切れる）。秘密鍵はリポジトリに入れない。手順は <https://modelcontextprotocol.io/registry/quickstart> 。そのときは `server.json` の `version` を上げ、`functions/mcp.js` が名乗る版（`serverInfo.version`）と揃える
