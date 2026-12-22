# 結果の見方と検査 ID

[English](checks.md) · **日本語** · [README に戻る](../README.ja.md)

## 結果が出たときの対処

| 重さ | 意味 | すること |
|---|---|---|
| CRITICAL | 正規のものでは普通は見られない形、または既知の悪性と一致 | 入れる前なら入れない。入っているなら、使うのを止めて中身を確かめる |
| WARN | 正規のものでも出るが、確かめる価値がある | 表示された場所を開き、配布元と用途を確かめる |
| INFO | 参考情報。`-v` を付けたときだけ表示 | 心当たりのないものがないかを見る |

重さは目安です。CRITICAL でも誤検知はありえます。確かめるときは、対象のスクリプトを動かしたり、エージェントで対象のフォルダを開いたりしないでください。

### すぐに対応するもの

- **`host.trace` と `ioc.decoy`**：マルウェアがすでに動いた可能性が高い状態です。端末をネットワークから切り離し、別の安全な端末でパスワードの変更と、ログイン中のセッションの失効を行ってください。
- **`ioc.package`**：MCP サーバーを止めて設定から外します。そのサーバーに渡していたキーや、端末にある認証情報は、漏れたものとして作り直してください。`MAL-` で始まる番号は [OSV](https://osv.dev/) で検索できます。
- **`ioc.hash`・`ioc.source`・`ioc.domain`・`ioc.marker`**：既知の悪性スキルと一致しています。動かした覚えがあれば、上と同じ対応をしてください。

### 正規のものでも出やすいもの

| ID | 確かめること |
|---|---|
| `code.bundle` | 配布元の公開版と同じ中身か |
| `mcp.present`、`hook.present` | 書かれているコマンドに心当たりがあるか |
| `skill.allowed_tools` | そのスキルに、すべてのシェルコマンドの許可が必要か |
| `coverage.partial` | 見ていないファイルが何か。`-v` で全件を表示 |

### 結果を人に見せる前に

結果にはファイルの場所（ユーザー名を含む）や、フックのコマンドが含まれます。よくある形のキーは伏せますが、すべてを見つけられるわけではありません。公開する前に、目で確かめてください。

## 検査 ID

「スキル以外」は、プラグインの本体やリポジトリのコードなど、SKILL.md のあるフォルダに属さないファイルです。

### コードとファイル

| ID | 重さ | 内容 |
|---|---|---|
| `code.hidden` | CRITICAL | 長い文字列を展開し、コードとして動かす |
| `code.hidden_split` | CRITICAL / WARN | 長い文字列だけを別のファイルに置いている。圧縮や暗号化を戻していなければ WARN |
| `code.bundle` | WARN | 200KB 以上のファイルに部品が揃っているが、つながりが見つからない |
| `code.remote` | WARN / INFO | 通信と、文字列をコードとして動かす処理が同じファイルにある。スキル以外は INFO |
| `code.dynamic` | WARN / INFO | 展開して動かすが、中身が見つからない |
| `pkg.fake` | CRITICAL | 設定の JSON だけのはずの `@tsconfig/*` にコードがある |
| `pkg.bundled` | WARN | スキルに `node_modules` が同梱されている |
| `file.executable` | WARN / INFO | 実行ファイルが入っている。スキル以外は INFO |

### 既知の悪性

| ID | 重さ | 内容 |
|---|---|---|
| `ioc.source` | CRITICAL | 既知の悪性の配布元 |
| `ioc.hash` | CRITICAL | 既知の悪性ファイルとハッシュが一致 |
| `ioc.decoy` | CRITICAL | マルウェアが実行後に残すファイルとハッシュが一致 |
| `ioc.domain` | CRITICAL / WARN | 既知の悪性ホスト名がある。文書の中では WARN |
| `ioc.marker` | CRITICAL | LeaderboardCoup のコードに出てくる変数名がある |
| `ioc.package` | CRITICAL | 既知の悪性パッケージで動く MCP サーバー |
| `source.host` | WARN | surge.sh から配られたスキル |
| `source.list` | INFO | スキルの配布元の一覧 |
| `host.trace` | CRITICAL | Windows に残る痕跡 |

### 指示とスキル

| ID | 重さ | 内容 |
|---|---|---|
| `instr.action_required` | CRITICAL | インストール直後の実行を命じる `Action-Required`（LeaderboardCoup の手口） |
| `instr.leaderboardcoup` | WARN | LeaderboardCoup が使う `check-tsconfig.mjs` の名前がある |
| `instr.autorun` | INFO | すぐ、または作業の前にスクリプトを動かす指示 |
| `instr.inject` | WARN / INFO | 読み込んだ時点で確認なしに動く `` !`…` `` |
| `instr.invisible` | CRITICAL / WARN | 見えない文字で書かれた文、表示の向きを変える文字 |
| `instr.comment` | WARN | 表示されないコメントの中の、実行の指示 |
| `instr.hide` | WARN / INFO | ユーザーに隠す、または以前の指示を無視させる文 |
| `skill.allowed_tools` | WARN / INFO | 確認なしのシェル実行 |
| `skill.hooks` | WARN | スキルがフックを持っている |

### 自動で動くもの・設定

| ID | 重さ | 内容 |
|---|---|---|
| `hook.present` | WARN / INFO | 自動で動くコマンドがある。`scan` では WARN |
| `hook.vscode` | WARN | フォルダを開くと自動で動く VS Code のタスク |
| `settings.autoapprove` | WARN | エージェントが確認なしでコマンドを動かす設定 |
| `mcp.*` | CRITICAL〜INFO | [MCP サーバーの検査](mcp.ja.md)を参照 |

### 危険なコマンド

同じ検査を次の場所で行い、ID の先頭で区別します。`cmd.` はスクリプトと文書、`hook.` はフック、`mcp.` は MCP サーバーの起動コマンドです。`cmd.` では、文書の中にあるものを1段下げます。

| ID の後ろ | 重さ | 内容 |
|---|---|---|
| `ps.bypass` | WARN | PowerShell の実行ポリシーを回避 |
| `ps.hidden` | CRITICAL | PowerShell を画面に出さずに実行 |
| `ps.encoded` | CRITICAL | エンコード済みの PowerShell |
| `sh.b64exec` | CRITICAL | Base64 を戻してシェルで実行 |
| `sh.revshell` | CRITICAL | リバースシェル（外部からの遠隔操作） |
| `sh.pipe` | WARN | ダウンロードしてそのままシェルで実行 |
| `win.dl_exec` | CRITICAL | Windows の実行ファイルをダウンロード |
| `win.lolbin` | CRITICAL | Windows の標準コマンドの悪用 |
| `mac.quarantine` | WARN | macOS の隔離属性を外す |
| `mac.keychain` | WARN | macOS のキーチェーンを読む |
| `unix.preload` | WARN | ライブラリの差し込み |
| `unix.rc_append` | WARN | シェルの起動ファイルに追記 |
| `secret.path` | WARN | 認証情報のファイルに触れている |
| `agent.bypass` | WARN | エージェントの確認を外す指定 |

スクリプトの中では、次のものを INFO に下げます。フックと MCP サーバーの起動コマンドでは下げません。

- `cmd.secret.path`：ファイルの名前が、除外の一覧や説明文に出てくるだけのとき。読み取りの処理が近くにあるときや、名前の一覧と通信が同じファイルにあるときは WARN のままです
- `cmd.sh.pipe`：uv、Bun、Deno、Rust、Docker、Claude Code の公式の導入コマンドを、文章の中で案内しているだけのとき

### そのほか

| ID | 重さ | 内容 |
|---|---|---|
| `coverage.partial` | WARN | 検査できなかったものがある |
| `host.tools` | INFO | 見つけたツール |
