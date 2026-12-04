# 核心 API

[English](../api.md)

核心 API 是进入 QuorumVault 的唯一入口。人和服务向它提出请求：开立客户、获取充值地址、发起或批准提现。它核对请求者是谁，记录请求，再把工作交出去。它不持有密钥，也不签名。

<p align="center"><img src="../images/zh/api.png" width="60%" alt="调用者发来请求。核心 API 核对身份，记录请求，启动工作流。签名在别处完成，也就是在签名区。"></p>

## 可以向它请求什么

| 方面 | 请求 |
|:---|:---|
| 客户 | 开立客户、获取充值地址、查询余额 |
| 提现 | 发起、批准或拒绝、查询状态 |
| 冷钱包 | 导出和导入补充文件，登记冷钱包的资金变动 |
| 密钥 | 登记、启用、清空或退役某一代密钥 |
| 检查 | 运行对账（Reconcile），校验审计记录 |

## 它对每个请求做什么

1. 核对调用者的令牌和角色（[身份](identity.md)、[人员](people.md)）。
2. 在任何改动之前，先记录是谁发起的；记录写不进去，就什么都不做。
3. 同一个请求重复发来时，返回第一次的结果，所以重试是安全的。
4. 启动一个[工作流](workflows.md)并立即应答；调用者稍后再查询状态。

发到这里的批准只是被转交：[签名区](signing-zone.md)会自己核对。

## AgentGate

有一个调用方是另一个产品的服务：AgentGate，它决定某个 AI 代理能不能付款。它只能请求一件事：为 Gate 管控钱包的一笔付款签名，并且要带上它为这笔付款签发的短期[凭证](gate-credential.md)。它出示自己的证书和令牌，其他任何请求都会被拒绝。核心只检查请求的形态，重复的请求得到第一次的答复；凭证由签名区检查。

## 运营控制台

核心还在 `/console/v1` 下提供一组只读 API，供运营控制台使用，契约见 `api/console-v1.openapi.yaml`。它有自己的登录检查：令牌必须属于真人、受众为 `qv-console`，并带有本 Vault 的组织（一个 Vault 只服务一个组织；组织缺失或不符返回 403 `org_mismatch`）和一个控制台角色（`console-viewer`、`console-operator`、`console-approver` 或 `console-admin`）。它不要求通行密钥，因为只读，也没有任何批准操作的路由。控制台令牌在 `/v2` 无效，`/v2` 令牌在这里也无效。浏览器只能从 `QV_CONSOLE_ORIGINS` 列出的来源调用。错误格式固定（`{"error": "<code>", "message": "..."}`），列表用不透明游标分页，每个用户有频率限制。`GET /console/v1/health` 显示核心、数据库、审计链、最近一次对账，以及 AgentGate 调用时出示过的客户端证书（到期时间和剩余整天数；核心对每个客户端每分钟最多记录一次，worker 在剩 30 天和到期时告警，Gate 空闲时也一样）；`GET /console/v1/signatures` 列出签名接口对 AgentGate 的答复（已签名或被拒，新的在前，含密钥 id 以及审计链的序号和哈希），数据来自审计链。`GET /console/v1/wallets` 列出热分片的各代密钥和冷地址，说明每个钱包的用途（`gate`、`withdrawals` 或 `cold`）、状态和余额；余额由 worker 每 45 秒（`-wallet-balances-interval`）从链上读入缓存，请求本身从不读链，每个余额都带有读取时的区块高度和时间；最新余额超过三个间隔（或没有余额）的钱包会标为 `stale`。业务配置里的阈值（`wallet_alerts`）可以把钱包标为 `low_balance`，仅供参考。签名区会报告自身状态，健康接口会显示出来（`signing_zone`：网关和两个 cosigner，心跳不到 60 秒才算在线；`guards_setting_version`：各自执行的 Gate 设置版本，三者都在线且一致时 `consistent` 才为 true）。网关把自己的一行写进业务库；cosigner 没有通往业务库的路径，所以每 15 秒把状态发布到自己的 Kafka 主题（`qv.zone.status.cosigner-b`、`-c`），只有它自己的链路证书能写，由 worker 存入。`GET /console/v1/gate-settings` 显示生效的 Gate 设置（在线检查者中最低的版本、密钥、时钟限制、签署的运维人员），`/gate-settings/{wallet_id}` 显示单个钱包的限额以及最近一小时和一天的用量。这些只是给人看的信息，核心不会据此做任何决定。

控制台还能发起并跟踪流程（flow）：可恢复的多步操作（之后会有接入 Gate 钱包、新增分片、续签证书等）。`POST /console/v1/flows`（console-operator 或 console-admin）接收 `kind`、`params` 和 `Idempotency-Key`，只记录流程及其全部步骤，由 worker 执行（`qv-worker` 中基于业务库轮询的引擎，不用 Temporal）。同一个 key 加同一个请求体返回同一个流程，请求体不同返回 409。`GET /console/v1/flows` 列出流程，`GET /console/v1/flows/{id}` 显示单个流程及其步骤，所以浏览器可以关闭再回来：流程本身就是记录，不依赖页面。等待中的步骤（等审批达到法定人数、等余额、等定时）由数据库里的数据推动。每个步骤和它的审计事件在同一个事务中提交，步骤是幂等的；worker 崩溃后，原租约到期，另一个 worker 接手并重新执行当时那个步骤。失败的步骤用 `POST .../steps/{name}/retry` 重试；`POST .../cancel` 可以终止流程，但一旦有不可撤销的步骤已经开始，就会被拒绝（409 `flow_irreversible`）。流程本身不批准任何事，所以这些路由不要求通行密钥。目前只有 `noop` 一种类型，它是测试用的，只存在于 dev 和 test 环境，生产环境会拒绝。 所有类型的步骤都遵守同一条规则：步骤必须幂等，并在上下文结束时停止，因为 worker 可能在步骤对外部的效果已经完成时丢失租约，下一个 worker 会再执行一次该步骤；因此数据库之外的效果必须以流程和步骤为键。没有租约心跳，所以步骤必须在租约（`-flow-lease`，默认 5 分钟）的五分之四内完成；更长的工作应拆成两个步骤，后一个等待前一个的结果。等待中的步骤起初每 `-flow-wait-poll`（2 秒）查看一次，之后逐渐变疏，最长每分钟一次。停止时 worker 让正在运行的步骤完成（在 `-stop-timeout` 内）并交还租约，这样其他 worker 可以立即接手这些流程。 worker 发布 `qv_flows{kind,status}`、`qv_flow_step_duration_seconds` 和 `qv_flow_step_failures_total` 指标。

控制台还可以提出变更并查看等待批准的事项。`POST /console/v1/changes`（角色 `console-operator` 或 `console-admin`，需要 `Idempotency-Key` 头）保存一个变更请求：类型和负载，请求人和组织取自令牌。它在 `QV_CHANGE_TTL`（默认 24 小时）后过期，过期后即使没有任何清理任务，也会显示为 `expired`。目前只有一种类型 `noop`，只在 dev 和 test 环境存在，生产环境拒绝；真正的类型随应用它们的功能一起加入。批准人签署的是变更的规范字节（`internal/change`：域 `qv-change-v1`、id、组织、类型、请求人、时间和负载）及其 SHA-256 哈希，由 `GET /v2/changes/{id}/intent` 返回，批准页面会在浏览器里再次核对。批准人使用与提现相同的机制：页面自己的登录（`qv-approval`、角色 `approver`、刚刚完成的通行密钥登录、真人）、带通行密钥断言或 Ed25519 签名的 `POST /v2/changes/{id}/approvals`，以及同一份批准人名单。请求人不能批准自己的变更（403 `self_approval`）；同一批准人重复批准只算一次；批准数达到任一提现档位中最严格的要求（未配置任何档位时为两个）后，变更变为 `approved`。与提现一样，核心只保存批准并检查其格式；持有批准人密钥的签名区在应用变更时才会真正验证。`GET /console/v1/approvals` 是一个统一列表，把提现和变更放在一起，新的在前，游标在两个来源之间保持稳定；`GET /console/v1/approvals/{kind}/{id}` 读取单项。每一项都带有指向批准页面的链接（`QV_APPROVAL_PAGE_ORIGIN`，控制台开启时核心必须配置）。控制台可以加上 `?return=<自己的 URL>`：其来源必须与 `QV_CONSOLE_ORIGINS` 中的某一项完全相等（https；dev 和 test 环境下回环地址可用 http；完全匹配，不是前缀匹配），页面会按自己的 `-return-origins` 再检查一遍；批准或拒绝之后，页面跳回该地址，URL 里只有 `#change=<id>&result=approved|rejected|error`，没有别的内容。控制台必须重新从自己的 API 读取状态，不能信任这个片段。 `approved` 只表示核心记录了足够多的不同批准人；在应用任何变更之前，签名区会验证这些断言（V9）。批准人在变更处于待批准状态时可以替换自己的批准（每个批准人只有一条，并写入审计），因此第一次断言有误不会堵住法定人数。拒绝沿用提现的规则（批准人或运维人员、真人、不需要刚刚完成的通行密钥登录）；页面会先要求确认，并可填写不超过 256 个字符的原因，原因写入审计。`/v2` 的变更路由也会拒绝 `org` 声明为其他组织的令牌（403 `org_mismatch`）。

Gate 设置可以在控制台中修改。`GET /console/v1/gate-settings/draft` 返回当前生效的设置，写成可编辑的文档（含 `version` 和 `next_version`）；通过 `POST /console/v1/changes`（类型 `gate_setting`，payload 为 `{version, setting}`）或类型为 `gate_setting` 的流程（参数 `{setting}`；步骤 `propose`、`await_approval`、`await_apply`、`finish`）提出变更。变更由签名区运维人员在审批页用通行密钥批准；`GET /console/v1/approvals/gate_setting/{id}` 显示它相对于当前生效设置的差异（`diff`）。签名区自己验证批准并应用变更，只有当网关和每个 cosigner 都报告了新版本，变更才变为 `applied`。详见 Gate 设置运行手册。

Gate 客户端和钱包保存在数据库的注册表里（`gate_clients` 存客户端，`gate_wallets` 存钱包），不再放在配置中。每个 Gate 有自己的客户端证书 `business/agentgate-<slug>`（旧名称 `business/agentgate` 作为一个已注册客户端保留），每个钱包只绑定一个客户端：签名接口只有在调用的证书是已注册且启用的 Gate 客户端、令牌带 gate 角色、并且钱包是该客户端的启用钱包时才服务；其余情况返回 403（`client_not_authorized` 或 `wallet_not_gate_governed`），且不记录任何内容。核心启动时把配置中的 `gate.wallets` 一次性导入注册表（绑定到旧客户端，有审计，绝不覆盖已有行）；之后以注册表为准，导入完成后从配置中删除 `gate.wallets` 即可摆脱该配置项。`GET /console/v1/gate-clients` 和 `GET /console/v1/gate-wallets` 按组织分页列出注册表；没有写入路由（数据来自导入、开发工具 `qv-gate`，以及之后的接入流程）。停用的钱包或客户端立即被拒绝；不会删除任何记录。
