<p align="center"><img src="https://raw.githubusercontent.com/kitepon/login-billing/main/.github/og.png" width="100%" alt="login-billing — 真夜中の水辺で、何も入っていない石の鍵穴の門のかたわらに、2羽のフクロウが直接あかりを交わしている"></p>

*何ひとつ中に残さない空の鍵穴の門のかたわらで、端末どうしが直接あかりを交わす「持っていないものは漏れない」設計を表しています。*

# login-billing

<p align="center">
  <a href="https://github.com/kitepon/login-billing/actions/workflows/ci.yml"><img src="https://github.com/kitepon/login-billing/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/kitepon/login-billing/releases/latest"><img src="https://img.shields.io/github/v/release/kitepon/login-billing?color=2149aa" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://login-billing.kitepon.dev/screen-placement/"><img src="https://img.shields.io/badge/guide-screen--placement-c65300" alt="Live screen placement guide"></a>
</p>

[English](README.md) · **日本語**

[画面配置ガイド（公開）](https://login-billing.kitepon.dev/screen-placement/) · [設計の変遷（ブログ記事）](https://kitepon.dev/blog/post/login-billing-oss/) · [Discussions](https://github.com/kitepon/login-billing/discussions) · [導入ガイド（英語）](docs/integration.md) · [セキュリティポリシー](SECURITY.md) · [コントリビュート](CONTRIBUTING.md) · [リリース](https://github.com/kitepon/login-billing/releases) · MIT ライセンス

マルチOS対応のAI開発基盤 [BellTeam](https://bellteam.kitepon.dev/) のゼロPII課金基盤として本番稼働しています。

> **持っていないものは漏れない。**
>
> - **あなたのサーバーに個人情報はゼロ。** 顧客データも、Stripe も、攻撃される認証データベースもありません。持っていないものは漏れようがありません。
> - **スマホが親、PC や Web が子。** 同じネットワーク上の QR で直接つなぎ、課金は、パターン 1〜4 では App Store と Google Play だけを使います（買い切りの単体 PC アプリ、パターン 5 は、Steam、Microsoft Store、直販で、アカウントを持ちません）。
> - **Swift・Kotlin・TypeScript・.NET が同じ契約に従います。** 画面配置と機種変更の対話式ガイドも用意しています（[画面配置・機種変更ガイド](https://login-billing.kitepon.dev/screen-placement/)）。
>
> Built and maintained by [Quo](https://x.com/QLyun35332) at [kitepon.dev](https://kitepon.dev/).

アプリ向けの、ログインと課金の共通ライブラリです。どのサーバーも、顧客に関する情報を持たず、中継せず、記録しません。各端末が Apple または Google で自分でサインインし、支払いの確認は本人の端末どうしで行い、製品のサーバーが持つのは公開鍵と役割だけです。

課金は、パターン 1〜4 では **App Store** と **Google Play** だけです（買い切りの単体 PC アプリ、パターン 5 は Steam、Microsoft Store、直販で、アカウントを持ちません。Stripe もカード情報も、こちらのアカウントもありません）。ライブラリはあなたのアプリに組み込まれるので、運用して信頼して守る中央の認証サーバーはありません。

## なぜ作ったか
アプリを売る定番の構成は、ログインの仕組みと Stripe です。すると、あなたのサーバーに「ログインと購読を結ぶテーブル」を置くことになります。メールアドレス、名前、決済の顧客 ID、パスワードの検証値、それらを同期し続ける Webhook です。その日から、情報漏えいの責任を恒久的に負い、法務と個人情報の手続きを抱え、攻撃者に狙われやすい認証サービスを運用することになります。

login-billing は、顧客をサーバーの外に出します。各端末が Apple または Google で自分でサインインし、購入を持つ本人のスマホが、同じネットワークの QR で他の端末を保証します。サーバーがあっても、持つのは公開鍵と役割だけです。漏れるものがそこにないので、**持っていないものは漏れません。**

## 個人情報ゼロの原則
- **どのサーバーにも顧客データを置きません。** 暗号化の有無にかかわらず、一切持ちません。「少しの間だけ」「便利だから」も置きません。持っていないものは漏れません。
- **各端末が自分でサインインします**（Sign in with Apple または Google。openid のみで、メールアドレスも名前も取りません）。ID トークンは必要な端末の中で確認し、あなたのサーバーには送りません。
- **支払いの証明はストアが持ちます。** 端末は自分のストアの署名付き購入記録を読みます。サーバー側には、パス・購入・アカウントのどれも残しません。
- **エラーはコードだけです。** トークン、サブジェクト、メールアドレス、名前、アドレス、鍵、署名を、ライブラリは決してログに出しません。

## 構成の概観
```mermaid
flowchart LR
  subgraph W["参加したい端末（PC / Web / 2台目のスマホ）"]
    W1["自分でサインイン<br/>（Apple または Google）"] --> W2["QR とコピーできるコードを表示"]
  end
  subgraph P["親のスマホ（App Store / Google Play）"]
    P1["自分でサインイン"] --> P2["QR を読み、自分のストアの<br/>購入を確認"]
  end
  W2 -- "同じ LAN で QR、または貼り付けた文字" --> P2
  P2 -- "ストアの署名付き証明を直接返信" --> W1
  P2 -. "署名付き add: 公開鍵と役割だけ" .-> S[("あなたのサーバー（任意）<br/>鍵穴だけ: 公開鍵 + 役割<br/>個人情報ゼロ")]
```
- **ローカルフォーム**（[docs/local-form.md](docs/local-form.md)）: 端末2台だけで、サーバーは使いません。入りたい端末が QR を出し、Apple または Google でサインインして購入を持つ本人のスマホがそれを読み、同じネットワーク（同じ LAN）で直接答えます。端末はストア自身の署名付き証明を確認して開きます。
- **鍵穴（keyholes）**（[docs/keyholes.md](docs/keyholes.md)）: サーバーを持つ製品向けです。サーバーは端末を、端末自身の公開鍵と役割（1つのエントリーに親は1台、子は何台でも）でだけ知ります。サインインも支払いも確認しません。ブラウザの子、親の引き継ぎ、親を失ったときの復旧を含みます。
- **チームモデル**（[docs/team.md](docs/team.md)）: チームで1つのデータを共有し、1人が支払う製品向けです。サーバーに何も持たない原則から、名前付きの5つの点（D1〜D5）で外れ、その限界を明記しています。
- **同じタブでのウェブ・リダイレクト**（0.30.0）: ブラウザ部分は同じタブで Google または Apple へ移動し、トークンを URL のフラグメントに載せて戻ります。ポップアップも Apple のスクリプトも使いません。戻ったら、何よりも先にフラグメントをアドレスから消します。

構造とデータの流れは [function-diagram.md](docs/function-diagram.md)、[data-flow.md](docs/data-flow.md)、[state-diagram.md](docs/state-diagram.md) に描いてあり、どの部分も `vectors/` の共通テストベクトルを再現します。

## ほかの方法との比較
| | **login-billing** | Auth0 / Firebase + Stripe | 自前の認証データベース + Stripe |
|---|---|---|---|
| あなたのサーバー上の顧客の個人情報 | **ゼロ**。暗号化していても持たない | メールアドレス、名前、決済 ID | メールアドレス、名前、決済 ID、パスワードの検証値 |
| 運用する（攻撃される）中央の認証サーバー | **なし**。組み込みライブラリ | 必要 | 必要 |
| 課金と Webhook の同期 | App Store と Google Play だけ。**Stripe も Webhook もなし** | 購読状態の同期に Stripe と Webhook | 購読状態の同期に Stripe と Webhook |
| OS をまたぐログインと購入の共有 | iOS・macOS・Android・Windows・Linux・Web で **LAN の QR による直接のやりとり + 鍵穴** | 中央データベースのアカウント。購入状態はバックエンドで同期 | 自前データベースのアカウント。購入状態はバックエンドで同期 |
| 画面配置と機種変更の取り決め | **対話式ガイドを同梱**。案 A と必須3要件 | 自分で設計する | 自分で設計する |

## 製品の5パターン
[公開ガイド](https://login-billing.kitepon.dev/screen-placement/)で、各パターンを模擬画面で確認できます。

| パターン | サーバー | 支払う人 | 形 |
|---|---|---|---|
| **1. 運営ホスト・サーバー利用課金** | 運営がホストする | サーバーの利用に対して、ユーザーがアプリで支払う | ローカルフォーム + 鍵穴。親は一層、子は二層 |
| **2. ユーザー無償設置・アプリ課金** | ユーザーが無償で自分で設置する | ユーザーがストア経由でアプリ内で支払う | 同じ画面配置。ユーザーのサーバーは課金を見ない |
| **3. 運営ホスト・親スマホ専用** | 運営がホストする | 親のスマホだけ | 一層目の親ボタンだけで、子の参加はなし。機種変更の必須3要件は必要 |
| **4. 運営ホスト・チーム単位課金** | 運営がホストする | 代表のスマホ1台がチームの分を支払う | [チームモデル](docs/team.md): 招待ページと QR。個人の親子 QR とは別 |
| **5. 単体PC・買い切り** | なし（サーバーもアカウントもない） | ユーザーが Steam、Microsoft Store、直販（`lbp5` ライセンス）のどれかで一度だけ支払う | `pc/`（`login_billing_pc`、契約 1.72〜1.76 の §13）。親子 QR はなく、こちらの課金窓口もない。パターン 1〜4 の課金は App Store と Google Play だけ |

**.NET の範囲:** .NET の部品（Android とデスクトップ）はパターン 1〜3（ローカルフォームと鍵穴）を扱います。パターン 4 のチームモデルのクライアントは、Web の部品、Swift、Kotlin/Android にあり、.NET の `TeamClient` はありません。パターン 5 は `pc/` の DLL で、.NET のパッケージではありません。

## クイックスタート
サーバー（TypeScript、Node >= 22 または workerd）。サーバーは端末を、端末自身の鍵でだけ知ります。
```ts
import { createKeyholes, MemoryKeyholeStore } from "@kitepon/login-billing/server";

const keyholes = createKeyholes({
  appId: "com.example.app",
  origin: "https://api.example.com",
  store: new MemoryKeyholeStore(), // テスト専用。本番はアトミックな write を持つ自前の KeyholeStore を渡す
});

// keys/start、keys/accept、keys/admit、keys/me、keys/leave などに `handle` をつなぐ（パスは受け取ったまま。接頭辞も署名の対象）
// （チームのサーバーは teams.handle にも url と tls を渡します。origin が https のとき、team/key は TLS で来た要求にだけ答えます。）
const response = await keyholes.handle({ method, path, headers, body, url, tls });
// 自前のルートでは、呼び出したのは誰か
const { entry, key, role } = await keyholes.verify({ method, path, headers, body });
```
子としての Web ページ（同じタブでのリダイレクト。ポップアップなし）。
```ts
import { BrowserDevice, IndexedDbKeyStore } from "@kitepon/login-billing/web";

const appId = "com.example.app";
const device = new BrowserDevice(appId, new IndexedDbKeyStore(appId), { keysUrl: "https://api.example.com/p/keys/" });
const redirect = { provider: "google", clientId: "<web client id>", redirectUri: location.origin + "/login" } as const;

button.onclick = () => device.startRequest(redirect); // タブが Google へ移動し、戻ってくる
const request = await device.finishRequest();        // 戻ったページで { id, qr, svg }。やることがなければ undefined
if (request) show(request.svg);                        // 親のスマホがこの QR を読む
```
参加したい端末としての Desktop（C#）と、親のスマホ（Swift、Kotlin）。
```csharp
var local = new DesktopLocal(new LocalConfig(audiences, googleDesktopClientId, appleRules, playRules,
    GoogleClientSecret: googleDesktopClientSecret), LocalStore.ForApp("YourApp"));
using var req = await local.MakeRequestAsync("google"); // サインインは1回だけ。そのまま QR を出す
Show(req.Qr);
var paid = await req.AwaitPaidAsync();                  // 親の返信。ストアの証明を確認済み
```
```swift
let answer = try await form.answer(qr: scannedText) { await askThePerson() } // Swift: 親のスマホ
```
```kotlin
val answered = local.answer(activity, scannedText) { askThePerson() }        // Kotlin（AndroidLocal）: 親のスマホ
```
すべての呼び出し、オプション、フローは[導入ガイド（英語）](docs/integration.md)にあります。

## 画面配置と機種変更
ボタンの置き場所は契約の一部です。配置を誤ると、二度サインインさせたり、参加の入口を隠したりするからです。要点は次のとおりです（全文: [docs/screen-placement.md](docs/screen-placement.md)、動くデモ: https://login-billing.kitepon.dev/screen-placement/）。

<p align="center"><a href="https://login-billing.kitepon.dev/screen-placement/"><img src="https://raw.githubusercontent.com/kitepon/login-billing/main/.github/simulator-layer1.png" width="100%" alt="画面配置シミュレーター（契約 1.76）: 一層目は「この端末で始める・再開」と「他の端末から参加する」の2つのボタンだけで、Apple / Google のサインインボタンはなく、両方の下に短い脚注がある"></a></p>

- **親は一層で、始めるのにサインインは要らず、1タップでストアの購入シートが開きます（契約 1.73・1.74・1.75）。** スマホとタブレットの一層目は、「この端末で始める・再開」と「他の端末から参加する」だけの2択です。前者は先にストアの購読を確認し、なければ App Store / Google Play の購入シートを**そのまま**開き（アプリ側の確認モーダルも同意チェックボックスも挟みません）、未紐付けの端末の鍵（`ensureUnboundKey()`）で始めます。**一層目に Apple / Google のサインインボタンは置きません。** 親が最初にサインインするのは後で、設定から別の端末を追加するときです。そのサインインが同じ鍵をその場でアカウントに結び付けます。ストア確認や通信の間はスピナーを出し、エラーは押したボタンのすぐ隣に出します。一層目の免責は、**2つのボタンの両方の下**（ボタンの間ではない）に置く2行以内の脚注（製品のパターンに正確な個人情報の方針と、利用規約・プライバシーポリシーへのリンク）だけです。2層目は子の参加だけ（Apple・Google・戻る）で、**親の引き継ぎのトグル・チェックボックス・リンク・ボタンは1層目にも2層目にも置きません**。新しいスマホはまず子として参加し、引き継ぎも親の昇格も設定だけで行います。製品にストアの初回無料期間がある場合は、始めるボタンの直下に1行で、ストアの内容と一致させて案内します。
- **子は二層。** 参加ボタンの先の画面で **Apple と Google の両方** を出し、選んだベンダーで `makeRequest(provider)` を1回だけ呼んで、QR、コピーできるコード、親のカメラへの案内を出します。Web・Windows・Linux は、この子の導線だけを出します。
- **QRの横に、コピーできるコードを出す（契約 1.70）。** 相手の端末にカメラがなくても手順が止まらないようにするためです。
- **機種変更は案 A（すべての製品で必須）。** 親と子の全端末を失うと、サーバー側のデータは復旧できません。ストアの購読はストアに残ります。そのため製品は次の3つを必ず実装します。（1）一層目のボタンの下に2行以内の脚注と利用規約・プライバシーポリシーのリンクを置く（購入シートの前にモーダルやチェックボックスを挟まない）。パターン 1（運営ホスト）では、**運営サーバーに個人を特定できる情報を、暗号化の有無にかかわらず一切持たないという個人情報保護の方針のため** 全端末を失うとサーバーのデータは復旧できないと書く。パターン 2（ユーザー設置・BellTeam など）では、データはユーザー自身のサーバーにありストアから購読を復元できるので、その警告は書かない。予備の子端末の登録のお勧めは、購入後の設定で案内する。（2）QR で親を引き継ぐ `makeRequest(provider, handOver = true)`（設定だけ）。（3）子から親への昇格 `recoverParent`。これはストアを使える部品（iPhone、iPad、Mac、Android）だけです。Windows、Linux、ブラウザは親になれないので、引き継ぎも昇格もありません。
- **チームのメンバー自身の2台目（契約 1.77）。** サインイン済みの端末で `authorizeReplacement(team)` を呼ぶと、10分間・1回限りの参照が返ります。製品はそれを `#lbs1:` のリンクか QR にして見せ、新しい端末は `recover` を呼びます。新しいメンバーの参加には使えません（招待は `#lbi1:` のままです）。[導入ガイド（英語）](docs/integration.md)を参照してください。

## 対応プラットフォームとリリース成果物
各リリース（[GitHub Releases](https://github.com/kitepon/login-billing/releases)）に下の成果物があり、ノートに **SHA-256** を載せています（GitHub は各アセットのダイジェストも表示します）。リリースをタグで固定し、使う前にチェックサムを確認してください。

| プラットフォーム | 成果物 | 導入 |
|---|---|---|
| サーバー / ブラウザ（TypeScript、Node >= 22、workerd） | `kitepon-login-billing-X.Y.Z.tgz` | `npm install https://github.com/kitepon/login-billing/releases/download/vX.Y.Z/kitepon-login-billing-X.Y.Z.tgz`。`@kitepon/login-billing/server`、`/web`、`/window-broker` を import |
| iOS 17、macOS 14（Swift） | タグ `vX.Y.Z` | Swift Package Manager で `https://github.com/kitepon/login-billing` の正確なバージョン `X.Y.Z` |
| Android（Kotlin、minSdk 26） | `login-billing-core-X.Y.Z.jar`、`login-billing-android-X.Y.Z.aar` | アセットをローカル依存として追加し、下の Maven 依存も追加 |
| .NET Android（net10.0-android） | `Kitepon.LoginBilling.Android.X.Y.Z.nupkg` | ローカル NuGet フィード。[導入ガイド](docs/integration.md)を参照 |
| Windows / Linux（.NET 10） | `Kitepon.LoginBilling.Desktop.X.Y.Z.nupkg` | 同じパッケージソースのマッピングを使うローカルフィード |
| Windows x64 の単体 PC アプリ（パターン 5） | `login-billing-pc-win64-X.Y.Z.zip` | `login_billing_pc.dll` と C・C++・Python のラッパー。[pc/README.md](pc/README.md)を参照 |
| 静的ページ | `apple-return-X.Y.Z.html` | Apple の戻りページ。`https://login-billing.kitepon.dev/apple-return` で配信 |

ローカルの jar と AAR には依存の一覧が含まれないため、これらを使う Android アプリは次を自分で追加します。
```kotlin
implementation("androidx.credentials:credentials:1.6.0")
implementation("androidx.credentials:credentials-play-services-auth:1.6.0")
implementation("com.google.android.libraries.identity.googleid:googleid:1.2.1")
implementation("com.android.billingclient:billing-ktx:9.1.0")
implementation("com.google.android.gms:play-services-code-scanner:16.1.0")
implementation("androidx.browser:browser:1.10.0")
implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.11.0")
implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
implementation("org.jetbrains.kotlin:kotlin-stdlib:2.4.21")
```

```sh
# リリースノートの SHA-256 とダウンロードしたファイルを照合する
sha256sum kitepon-login-billing-X.Y.Z.tgz
```

## 使い方と設定
どの部分も、同じローカルフォームと鍵穴を持ちます。言語ごとの API は [function-diagram.md](docs/function-diagram.md) にあります。フローごとの設定は[導入ガイド（英語）](docs/integration.md)にまとめています。
- ローカルフォーム（Desktop、Apple、Android、スマホ側の応答、スキャンしたテキストの振り分け、ローカルネットワークの義務）
- 子としてのブラウザ（`startRequest` / `finishRequest` のリダイレクトフロー、サーバー側の `createKeyholes`、`Login-Billing-Key` の CORS）
- 参加コードと戻りリンク（アプリが2つ入った1台の iPhone、スキャナーなし）
- 鍵穴、親の引き継ぎ、親を失ったときの復旧、スキャナーなしの交換端末の追加
- チームモデル（サーバー、マスターキーの窓口、ブラウザ、Swift と Kotlin のクライアント、既存チームの移行）
- .NET Android の注意（D8 の「defined multiple times」を防ぐ MAUI のパッケージ固定、鍵穴の HTTPS セッション）

製品が持つのは、売るもの、価格、画面と文言、独自のルート、鍵穴の保存アダプターです。ライブラリが持つのは仕組みです。フォークも改変も再実装もしないでください。

## セキュリティモデルと明記した限界
最初に [SECURITY.md](SECURITY.md) を読んでください。限界は、それぞれの規則のそばに書いてあります（[docs/local-form.md](docs/local-form.md)、[docs/keyholes.md](docs/keyholes.md)、[docs/team.md](docs/team.md)）。脆弱性は、公開の issue ではなく GitHub の Private Vulnerability Reporting で報告してください。

リリースは、実機で動かすまで開発版です。何を試して何を試していないかは、リリースノートに書いてあります。

## 開発とテスト
- JS: `cd js && npm ci && npm test`（ビルドと、鍵穴・ウェブ部分・Apple 戻りページの node テスト）。`npm run test:workerd` で workerd 上の鍵穴ハンドラーを動かします。
- Kotlin: `cd android && ./gradlew --no-daemon test`（JDK 21、Android SDK platform 36）。
- .NET: `android/dotnet/build.sh`（android ワークロード入りの dotnet 10）と `desktop/build.sh`。
- Swift: Mac で `swift test`（署名なし）。

リポジトリの構成: `js/src/server`、`js/src/web`、`apple/`、`android/core`、`android/android`、`android/dotnet`、`desktop/`、`site/` と `pages/`（静的サイト: 43言語の雛形と、そのまま配るファイル）、`vectors/`、`docs/`。`docs/architecture/modules/*/module.json` が、各ファイルをモジュールとその提供・利用ポートに対応づけます。プルリクエストの前に [CONTRIBUTING.md](CONTRIBUTING.md) を読んでください。

## ライセンス
[MIT](LICENSE) © 2026 kitepon
