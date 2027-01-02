# Okey 极简密钥中心 / Minimal Secret Center

中文：极简 Key 存放调用中心，一张密钥表、无分组。密钥默认不出软件：程序带单把密钥的令牌请求
`POST /v1/proxy`，中心校验域名白名单后注入密钥转发，响应中密钥明文打码。
取用模式 `GET /v1/secrets` 默认关闭，按密钥开关打开才允许，且仅主账号令牌可取用；分账号令牌只能代理调用，禁止明文取用。
界面中英双语，跟随浏览器语言，无切换按钮。主界面一张表，日志点右上角图标单独查看（分页+导出 CSV），改密码/导出备份/导入备份/登出也在右上角图标。arm64 / x86_64 双架构（python:3.13-slim 多架构镜像）。

English: Minimal key store + credential proxy, one flat table, no groups. Secrets never
leave the service by default: callers POST /v1/proxy with a per-secret token,
the service checks the domain allowlist, injects the secret, forwards, and
redacts the secret from responses. Fetch mode GET /v1/secrets is off by
default per secret. Bilingual UI following browser language. Multi-arch arm64/x86_64.

## 界面截图 / Screenshots

| 中文 | English |
|---|---|
| ![中文：创建管理员](docs/zh-01-setup.png) | ![English: setup](docs/en-01-setup.png) |
| ![中文：主密钥](docs/zh-02-masterkey.png) | ![English: master key](docs/en-02-masterkey.png) |
| ![中文：密钥列表](docs/zh-03-keys.png) | ![English: keys](docs/en-03-keys.png) |

## 部署 / Deploy
```bash
mkdir -p data secrets && sudo chown -R 10001:10001 data secrets && chmod 700 data secrets
# 容器以 UID 10001 运行：bind mount 目录属主必须是 10001，否则容器无权写入
# (container runs as UID 10001; bind-mounted dirs must be owned by 10001)
docker compose pull && docker compose up -d   # 拉取 GHCR 镜像（公开 compose）；本地构建部署改用 docker compose up -d --build
# 打开 http://<你的主机>:8210（compose 默认只绑本机/局域网，见 compose.yaml 的 ports）
```
首次部署没有默认账号：第一次打开显示「创建管理员」页，自己设用户名和密码
（至少 8 位），创建后自动登录；之后只显示登录页，注册接口关闭。
谁先注册谁就是管理员，所以部署后请马上打开注册，不要把未注册的实例
暴露给别人。内网直连（局域网+尾网明文 HTTP）与公网 HTTPS 入口（经反向代理/Tunnel，见「公网 HTTPS 入口」节）并存；应用本身不直接监听公网。
创建管理员后会弹一次主密钥（64 位十六进制，解密备份用），只显示这一次、
关掉不再显示，审计记 `master_key_shown`（不记值）。请单独存密码库，
不要和备份放一起；恢复时把这串存为 `secrets/master.key`（权限 600）。
恢复旧备份也可以在创建管理员页选填旧主密钥（64 位十六进制粘贴，或选 .key 文件上传，32 字节二进制/64 位十六进制文本均可）：填了就用它
替换自动生成的（审计记 `master_key_imported`，不回显），不填自动生成弹一次。
库里已有密钥且旧主密钥解不开时拒绝填入，防把已有密钥孤儿化。

First run has no default account: open the page, create the admin
(username + password, 8+ chars), and you are logged in. After that only
the login page shows and registration is closed. Whoever registers
first becomes admin, so register right after deploying. LAN + tailnet
bind only, never public. After creating the admin, the master key
(64-char hex, decrypts backups) is shown exactly once; store it
separately (e.g. password manager), never with the backup. To restore
an old backup you may instead paste the old master key (64-char hex)
or upload the .key file (raw 32 bytes or 64-char hex text) on the
create-admin page: it replaces the auto-generated key and is
never echoed back; leave it empty to auto-generate.
上游代理 UPSTREAM_PROXY 环境变量配置，可设空关闭（compose 里 `.env` 写
`UPSTREAM_PROXY=` 即直连；不写则直连（公开版 compose 默认空））。服务 32 线程
（`THREADS` 可调），单令牌代理并发上限 8（`TOKEN_CONCURRENCY` 可调），
慢调用不会卡死界面与健康检查。代理响应默认最多 32 MiB（按解压后字节计），
总时长最多 120 秒，可用 `MAX_PROXY_RESPONSE_BYTES` 与
`MAX_PROXY_DURATION_SECONDS` 调整；超限会中止流并释放并发槽。
Proxy responses default to a 32 MiB decompressed-byte cap and a 120-second
total duration (`MAX_PROXY_RESPONSE_BYTES`, `MAX_PROXY_DURATION_SECONDS`);
exceeding either aborts the stream and releases its concurrency slot.
Secret values are capped at 16 KiB (`MAX_SECRET_VALUE_BYTES`).

## 代理调用 / Proxy call
```bash
curl -X POST http://<你的主机>:8210/v1/proxy \
  -H "Authorization: Bearer <token>" -H 'Content-Type: application/json' \
  -d '{"secret":"API_KEY","url":"https://api.example.com/v1/x","method":"POST","body":{"a":1}}'
```

## 令牌管理 / Tokens
- 建令牌可填用途（`name`）、有效期（`expires_in_days` 1–3650，不填默认 90 天，显式 `null` 永不过期；已有令牌不受影响）、允许方法（`allowed_methods`）和允许路径前缀（`allowed_paths`，逗号分隔）。
- 过期令牌自动 401；受限令牌只能代理调用，`GET /v1/secrets` 明文取用返回 403；设置 `allowed_paths` 时按 URL 规范化后的路径匹配，百分号编码路径一律拒绝。
- 界面显示每条令牌的申请人（`created_by`）、用途、状态、创建/到期时间、最近使用时间与 IP、调用次数（含成功 `ok_calls`/失败 `fail_calls`）、限制；支持编辑（`PATCH /api/tokens/<id>` 改用途/到期/限制，其中到期和限制仅管理员可改）、续期 30 天、吊销、彻底删除（`DELETE /api/tokens/<id>/purge`，仅限已吊销/已拒绝/已过期，审计保留），管理员可一键「清理失效令牌」（`POST /api/tokens/purge-expired`）。
- 界面搜索支持键名、令牌用途、申请人；快到期（≤7 天）的令牌高亮显示剩余天数；审计日志支持操作人/动作/起止日期筛选（`actor/action/from/to`）。
- 已吊销/已拒绝/已过期令牌默认折叠在「已吊销/已拒绝/已过期」里，默认只显示有效/待审批令牌。
- 预导入回滚快照 `data/okey.db.pre-import-*.db` 只保留最近 5 份（启动和每次导入结束时清理旧的；只删自动生成的快照，不动手动导出的备份）。
- 审计日志支持按操作人/动作/时间筛选（`actor/action/from/to`），`GET /api/audit/verify` 校验哈希链完整性。
- ntfy 通知（`NTFY_URL`/`NTFY_TOPIC`/`NTFY_AUTH`）：分账号申请令牌待审批提醒，以及同 IP 5 分钟内登录失败 ≥5 次、1 分钟内无效令牌请求 ≥20 次的安全告警（冷却 1 小时）。

## 备份 / Backup
界面右上角导出图标可下载备份数据库：密钥值为 AES-256-GCM 密文、不含主密钥，
但用户名、密码/令牌哈希、审计日志、密钥元数据是明文，**按敏感文件保管**。
恢复：界面右上角导入图标（仅主账号）上传备份文件即可：导入只恢复密钥、
令牌、日志（已吊销令牌可能复活；创建者不是当前账号的令牌——如已删分账号
的旧令牌——导入时一律吊销，不会复活），**当前账号、密码、登录状态和两步验证（2FA）状态保留，
备份里的账号与 2FA 不导入、不覆盖**（旧备份不会关闭已启用的 2FA），弹窗有警告；
导入前自动把当前库快照到 `data/okey.db.pre-import-<时间>-<随机>.db`（600，
可回滚；自动快照只保留最近 5 份，启动与每次导入结束时清理更旧的自动快照（不删手动备份），校验备份完整性、精确 schema 白名单（表/列/类型、行类型与取值、引用不悬空、
审计哈希链连续）、备份 HMAC 签名（覆盖全部表数据、元数据如允许域名/取用开关
及完整 schema DDL 含索引定义，篡改即拒绝；旧版无签名或旧版签名备份拒绝导入，
请用当前版本重新导出）、必需唯一约束（键名/令牌哈希/用户名）齐全、
含管理员账号、且当前主密钥能解密全部密钥才执行，否则拒绝且不动当前数据；
导入先关门禁再等已进入的请求全部完成（排空，超时则放弃导入返回 503），
导入期间新请求返回 503，防并发改动被恢复覆盖；
无密钥绑定/无创建者的旧令牌导入时一律吊销且不能调用；
导入后不用重新登录。导入已成功但完成审计写入失败时返回成功加警告，
不要重复导入。导入上限单独放宽（默认 256MB，`MAX_IMPORT_BYTES` 可调），
不受一般请求体 10MB 上限影响，日志再多导出的备份也能导回。
自动预导入快照只用于手动回滚，不含导入所需的有效 HMAC，不能经导入弹窗再次上传；要撤销已成功导入，需按下方手动文件恢复步骤操作。手动恢复会恢复快照中的账号，与导入弹窗保留当前账号不同。
手动恢复也可以：停容器，删除 `data/okey.db-wal` 与
`data/okey.db-shm`（防旧 WAL 回放），把备份文件放回 `data/okey.db`，
放回原主密钥 `secrets/master.key`（权限 600），启动。
Restore via the import icon (admin only): restores secrets/tokens/log only
— current accounts, passwords and login session are kept, backup accounts
are not imported, and tokens whose creator is not a current account
(e.g. a deleted sub-account's) are revoked on import, never resurrected —
after integrity/exact-schema/audit-chain/HMAC-signature (covering all
rows, metadata and the full schema DDL incl. index definitions)/
unique-constraint/admin/decrypt checks
(unsigned or old-signature backups are refused; re-export with the
current version); import first closes the gate and drains in-flight
requests (aborting with 503 on timeout) before restoring;
auto-snapshots the current DB into `data/okey.db.pre-import-*.db` first.
Those pre-import snapshots are rollback copies without a valid import HMAC,
so the import dialog rejects them; use the manual file-restore steps above to
undo a completed import. Manual restore also restores the snapshot's accounts.
主密钥文件缺失但数据库里有密钥时，程序拒绝启动并报错，不会静默生成新主密钥。
主密钥与已有密钥不匹配（换错 key）且已有账号时同样拒绝启动，防新旧密钥混写孤儿化。
主密钥文件权限必须恰为 `600`，否则服务拒绝启动。
The master-key file must have mode `0600`; otherwise startup is refused.
数据库 `data/okey.db` 与主密钥 `secrets/master.key` **分开备份**：
数据库可进常规备份，主密钥单独存密码库。主密钥丢失 = 密钥不可恢复；
两者同包泄露 = 全部密钥泄露。
Back up DB and master key separately. Losing master key = unrecoverable.

## 清理 / Cleanup
```bash
# 在项目目录停止服务（保留数据库、主密钥和项目文件）
docker compose down
# 可选：仅当没有其他项目使用该镜像时删除镜像
docker image rm okey:1.0.0
```

**永久删除项目目录会同时销毁数据库、加密密钥和应用文件，无法通过镜像恢复。只有在已分别完成并验证数据库与主密钥备份后，才考虑删除项目目录。**

Stopping the container keeps the bind-mounted database and master key. Permanently deleting the project directory also destroys both; verify separate, recoverable backups first.

## 安全设计与参考 / Security design & references
- OWASP Secrets Management Cheat Sheet: 集中存储、最小权限（一把密钥一令牌+域名白名单）、审计、密钥不进代码/日志、主密钥与数据分离。
- OWASP ASVS V2/V3/V7: Argon2id 密码哈希、会话 HttpOnly+SameSite=Strict、3h 过期、登出/改密服务端失效、登录限流、CSRF 双提交。
- OWASP SSRF Prevention Cheat Sheet: 域名白名单、代理只许 https（443，http 返回 400，防密钥明文转发）、拒绝 URL 内嵌凭据、不自动跟随重定向、剥离 Cookie/Authorization/Host 等请求头。注入头名保存时校验，禁用 Host/Cookie/Content-Length 等。
  解析后 IP 校验（仅普通公网单播，任一解析结果为私网/回环/链路本地/组播/site-local/NAT64 等特殊段即拒绝）
  在直连和上游代理（UPSTREAM_PROXY）两种模式都生效，且连接**钉在校验过的 IP** 上：
  请求 URL 的主机换成该 IP 字面量，代理只 CONNECT 到这个 IP、不再二次解析域名，
  分流 DNS / DNS rebinding 把域名指到私网也进不去；TLS SNI、证书校验和 Host 头
  仍用原域名。代价：本地解析不到的域名直接 502（不靠代理解析兜底），
  本地解析若返回 fake-ip 等非全局地址会被拒绝。
  每个 HTTPS 域名使用独立的连接池（按主机名隔离），不同域名解析到同一 IP
  也不会共用 TLS 连接，避免跳过另一域名的证书/SNI 校验。
- tokenless / Gatehouse 设计: 写只不可读（界面只显示末4位）、域名白名单、响应打码（原文、URL 编码大小写、quote_plus、JSON 转义形式与响应头）、审计失败关闭（审计写失败拒绝代理/取用/导出/登录；初始化创建管理员、登出、增删改密钥、建/吊销/审批令牌、改密码、建/删分账号与审计同事务，审计写失败整笔回滚返回 503，不留无审计的变更）。打码是防误回显的纵深防御：Base64、十六进制、分段拼接等变体无法靠字符串打码完全防住，不保证恶意上游无法编码泄露；真正边界是域名白名单和不调用不可信上游。
- NIST SP 800-57: 密钥用途分离（HKDF 派生加密/会话子密钥）、主密钥约1年轮换建议、AES-256 强度、生命周期（生成/使用/吊销/销毁）。
- 令牌 256-bit 随机、只存 SHA-256 哈希；AES-256-GCM 每条独立 nonce、AAD 绑定键名（旧项目数据保留原 AAD 迁移）；
  审计日志使用长度前缀字段编码的哈希链（兼容验证旧版分隔符链）；SQL 参数化；XSS 转义；CSP 等安全头；请求体与代理响应体/时长上限。
- 审计 CSV 导出做公式注入中和（单元格首字符或前导空白/换行后为 `= + - @` 等公式字符时前置单引号），Excel/LibreOffice 打开不会执行公式。
- 限流表带锁+硬上限（1 万键 LRU 淘汰）；`/v1` 无效/缺失令牌按 IP 限流（60 次/分钟），随机伪造令牌不会刷大内存；有效令牌单独 600 次/分钟。

## 分账号 / Sub-accounts
主账号（首次注册者）右上角图标可创建/删除分账号。分账号只能看密钥列表
（无值末4位）、给已有密钥建令牌（备注自动标分账号名）、吊销自己建的令牌、
改自己密码；不能增删改密钥、导出备份、管分账号，**也不能看审计日志**
（日志只有主账号看，分账号操作仍入审计供主账号查）。主账号删除分账号时，
其全部令牌一并吊销失效。权限在后端强制校验，不只前端隐藏。
Sub-accounts can only list secrets (no last-4), create tokens (auto-labelled),
revoke their own tokens, and change their own password. No secret editing,
export, user management, or audit-log access (admin only; sub-account actions
are still audited). Deleting a sub-account revokes all its tokens.
分账号建令牌时经 ntfy 通知主账号（登录/吊销不通知，失败不阻塞）：
环境变量 `NTFY_URL`（默认空=关闭；生产在 compose 里显式设置）、`NTFY_TOPIC`（默认 okey）、
`NTFY_AUTH`（user:password，只走环境变量/.env，不硬编码）、`PUBLIC_URL`（通知点击跳转地址，默认空）、`OKEY_HELP_ADDRESS`（`/api/help` 里显示的地址，默认占位符）。通知包含分账号名、密钥名和备注，不包含令牌明文；不需要通知就保持 `NTFY_URL` 为空。
分账号建令牌先挂起待审批（状态 pending，令牌暂不可用），ntfy 通知主账号（建令牌限流：分账号 10 次/5 分钟、主账号 60 次/5 分钟，通知 60 秒内合并）；
主账号界面「待审批令牌」列表批准后生效、拒绝则作废（rejected）；pending 超过 7 天未批准自动失效并入审计（`token_pending_expired`）。
分账号界面显示令牌状态待审批/已生效/已拒绝。主账号自己建令牌免审批。
审批动作入审计（token_approve / token_reject）。审计日志主账号界面分页查看全部（每页 50 条），「导出日志」下载全部日志 CSV（含哈希链字段，导出动作本身入审计）。
AI 调用：`GET /api/help` 纯文本全流程说明（登录→建令牌→等审批→代理调用），
默认英文，带 `Accept-Language: zh` 或 `?lang=zh` 返回中文（`?lang=en` 强制英文）；
`GET /api/my/tokens`、`GET /api/tokens/<id>` 查令牌审批状态。

## 申请凭据 kka_ / Apply keys
主账号在分账号弹窗给分账号发放申请凭据（`kka_`，只显示一次，库里只存
sha256 哈希；弹窗可填凭据名、`allowed_secrets` 白名单和有效天数，默认 90 天）。代理用
`POST /api/apply/tokens`（Bearer kka_，不收 cookie）提交令牌申请，
`allowed_methods` 与 `allowed_paths` 必填，申请出的令牌仍是 pending，
主账号批准后才生效；`GET /api/apply/mine` 查自己申请状态。kka_ 不能
代理调用、取密钥明文、批准或管理任何东西（401），泄露最坏只能塞待
审批申请（限速 10 次/5 分钟、ntfy 通知、随时吊销）。删分账号连带
吊销其申请凭据；备份包含 apply_keys（仅哈希），旧备份无此表可导入，
恢复后凭据为空需重发，导入时非当前分账号的凭据自动吊销防复活。
Admins issue apply keys (`kka_`, shown once, sha256 at rest, 90-day
default, optional `allowed_secrets` allowlist) in the sub-account
dialog. Agents apply via `POST /api/apply/tokens` (Bearer kka_, no
cookie; methods+paths mandatory; result stays pending until approved)
and poll `GET /api/apply/mine`. A kka_ can never proxy, fetch, approve
or manage (401). Deleting a sub-account revokes its apply keys; backups
include apply_keys hashes, pre-kka backups import with none.

## 管理员两步验证 / Admin 2FA
管理员可在改密码弹窗里绑定 TOTP 两步验证（扫码或手动输入密钥），启用后
管理员登录需动态码或恢复码（恢复码只显示一次，请保存）；子账号、申请
凭据和令牌调用不受影响。重新绑定时旧验证在新码验证成功前保持有效，
不会因开始重绑就被关掉；设置/启用/解绑/重生恢复码都要当前密码。
Admins can enable TOTP two-step verification from the change-password
dialog; only admin login is challenged. Re-binding keeps the old factor
valid until the new code verifies. Setup/enable/disable/regenerate all
require the current password.

## 更新提醒 / Update reminder
默认关闭、不外联。显式设置 `UPDATE_CHECK_URL` 后，服务端至多每 24 小时
检查一次最新版本标记（3 秒超时、失败静默、并发单飞只发一次），仅当存在
严格更高的 `vX.Y.Z` 版本时给管理员显示页内横条；只提示、绝不自动下载或
升级。检查时间持久化在 `data/update-check.json`（0600），重启不重置 24 小时窗口；
「稍后」仅本次会话隐藏，「关闭」按版本记 1 年 Cookie。当前版本由 `APP_VERSION` 给出（默认 `1.0.0`）。
Disabled by default with no outbound requests. Set `UPDATE_CHECK_URL`
explicitly to enable: the server checks a latest-version marker at most
once per 24h (3s timeout, silent on failure, single-flight under
concurrency) and shows an in-page banner to admins only when a strictly
newer `vX.Y.Z` exists. It never downloads or upgrades anything.
The check time persists in `data/update-check.json` (0600) across restarts;
“Later” hides for this session only, “Close” is remembered per version for 1 year. Current version: `APP_VERSION`
(default `1.0.0`).

## 公网 HTTPS 入口 / Public HTTPS entry
与内网直连分开：`PUBLIC_URL` 是 ntfy 点击目标（局域网/尾网直连口径），
保持不变；公网入口由反向代理/Tunnel 主机名构成，与它解耦，应用本身
仍只提供明文 HTTP。Cookie 的 `Secure` 默认失败关闭：仅当立即对端在
显式名单 `OKEY_TRUSTED_PROXIES`（逗号分隔；生产 compose 显式填实测 Tunnel 回源对端，代码默认空）内、且转发头
`X-Forwarded-Proto` 首个值为 https 时才设置；其余情况不加，直连明文
登录不受影响。帮助里的公网地址由独立变量 `OKEY_PUBLIC_HTTPS_URL`
给出（默认空=占位符）。注意 Docker 端口映射会改写对端地址，名单须按
实际部署拓扑填写，不要把普通客户端地址加入名单。公网暴露后请立即
给管理员开启两步验证（见上节）。
Separate from direct access: `PUBLIC_URL` is the ntfy Click target
(LAN/tailnet direct口径) and stays unchanged; the public entry is the
reverse-proxy/Tunnel hostname, decoupled from it, and the app itself
still serves plain HTTP only. Cookie `Secure` fails closed by default:
it is set only when the immediate peer is in the explicit
`OKEY_TRUSTED_PROXIES` allowlist (comma-separated; production compose sets only the measured Tunnel origin peer, code default empty)
and the first `X-Forwarded-Proto` value is https; otherwise it is
omitted and direct plain-HTTP login is unaffected. The public address
shown in `/api/help` comes from the separate `OKEY_PUBLIC_HTTPS_URL`
variable (empty = placeholder). Note that Docker port publishing
rewrites the peer address, so fill the allowlist for your actual
topology and never allowlist ordinary client addresses. Once exposed
publicly, enable two-step verification for the admin account right
away (see the section above).

## 捐赠 / Donate
Okey 免费使用。如果它对你有帮助，欢迎自愿捐赠支持后续开发：
[PayPal.Me/kk126777](https://paypal.me/kk126777)。捐赠完全自愿，
不影响任何功能使用。
Okey is free to use. If it helps you, voluntary donations to support
further development are welcome:
[PayPal.Me/kk126777](https://paypal.me/kk126777). Donations are
entirely optional and do not affect any functionality.
