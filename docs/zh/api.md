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

核心还在 `/console/v1` 下提供一组只读 API，供运营控制台使用，契约见 `api/console-v1.openapi.yaml`。它有自己的登录检查：令牌必须属于真人、受众为 `qv-console`，并带有本 Vault 的组织（一个 Vault 只服务一个组织；组织缺失或不符返回 403 `org_mismatch`）和一个控制台角色（`console-viewer`、`console-operator`、`console-approver` 或 `console-admin`）。它不要求通行密钥，因为只读，也没有任何批准操作的路由。控制台令牌在 `/v2` 无效，`/v2` 令牌在这里也无效。浏览器只能从 `QV_CONSOLE_ORIGINS` 列出的来源调用。错误格式固定（`{"error": "<code>", "message": "..."}`），列表用不透明游标分页，每个用户有频率限制。`GET /console/v1/health` 显示核心、数据库、审计链和最近一次对账；`GET /console/v1/signatures` 列出签名接口对 AgentGate 的答复（已签名或被拒，新的在前，含密钥 id 以及审计链的序号和哈希），数据来自审计链。`GET /console/v1/wallets` 列出热分片的各代密钥和冷地址，说明每个钱包的用途（`gate`、`withdrawals` 或 `cold`）、状态和余额；余额由 worker 每 45 秒（`-wallet-balances-interval`）从链上读入缓存，请求本身从不读链，每个余额都带有读取时的区块高度。业务配置里的阈值（`wallet_alerts`）可以把钱包标为 `low_balance`，仅供参考。
