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
