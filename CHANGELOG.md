# CHANGELOG

## 0.10.1 · 2026-12-22

### 修复

- 流记录分区表（`flow_window` / `flow_nic_window` / `internal_flow_session`）新增保留清理：
  证据服务启动时立即清理一次，之后每小时删除超过保留期的历史分区（`DROP TABLE`），
  避免流数据持续累积写满磁盘。保留天数由 `[flow] retention_days` 配置（默认 30 天，
  可设 7 天；`0` 非法），清理失败只记日志并在下一轮重试，不影响写入。

## 0.10.0 · 2026-12-18

### 新增

- 证据 `kind` 新增 `agent_diagnose_report`（自检报告，`wist.selfcheck.agent/v1`）与
  `watch_flow_report`（限时观测摘要，`wist.watchflow.report/v1`），保留期 30 天。
- 写端口按报告头 `report_schema` 路由到对应 `kind` / 敏感度；调查报告的敏感度以
  题面注册表为准（报告体声明仅作为旧题面兼容回退），并忽略报告体试图降档的声明。

### 变更

- 敏感度词表复用 `wist-contracts` 的 `InvestigationSensitivity`（单一真源）。
- 依赖 `wist-contracts` 0.19 → **0.20**。

## 0.9.0 · 2026-12-17

### 新增（内网关注流会话：`wist.internal_flow/v1`，issue #68）

- 写入 `POST /internal/flows` 接受 `wist.internal_flow/v1` 会话记录（与 host/nic 记录
  同批可混，按 schema 分流）；独立表 `internal_flow_session`（迁移 `0008`，按 `first_seen`
  天分区，会话幂等键含 `first_seen`，重发覆盖）；校验闭集/来源自洽/`session_time_reversed`
  /`partial_reason` 与契约同口径。
- 新增读端点 `GET /internal/flows/internal`：按时间窗重叠（`last_seen >= since &&
  first_seen < until`）返回会话行，支持 `host_id` / `rule_id` / `peer` / `direction` /
  `protocol` / `port` / `peer_port` / `exclude` / `traffic_role` / `instigated_by` /
  `initiated_direction` 筛选与 `cursor` 翻页；返回行含 `rule_id` 与 `first_seen` /
  `last_seen` 与原源字段，与窗口平面分开不混算。
- `flow_ingest_state` 累计计数包含内网会话记录。

### 新增（流记录 v2 双读与连接来源筛选）

- 写入接受 v2 记录版本：`wist.host_flow/v2`（`internet` 面）与 `wist.nic_flow/v2`（`full` 面），
  v1 / v2 双读（老版本与新版 agentd 可同时写入）。v2 新增 `traffic_role` / `instigated_by` /
  `initiated_direction`（恒出现）与可选 `tcp_flags`，闭集与自洽校验与契约一致
  （`forwarded` / `unknown` 不得声称 `local` / `remote`）；v1 记录带来源字段会被拒绝
  （`origin_fields_require_v2`，加字段必须升版本）。
- 迁移 `0007_flow_origin_columns.sql`：`flow_window` 与 `flow_nic_window` 新增四列，
  老数据默认 `unknown` / `null`，不改唯一键（来源字段不参与幂等键）。
- 返回行新增 `traffic_role` / `instigated_by` / `initiated_direction` / `tcp_flags`；
  v1 历史行三字段恒为 `unknown`、`tcp_flags` 为 `null`。
- `GET /internal/flows` 与 `GET /internal/flows/aggregate` 新增 `traffic_role` /
  `instigated_by` / `initiated_direction` 筛选（闭集，越界 400；v1 历史行归 `unknown`）。
- 聚合边的 `initiator` 开始取记录 `instigated_by`：只出现同一侧才给出 `local` / `remote`，
  两侧冲突或全是 `unknown`（含 v1 历史行）时为 `unknown`。

### 升级顺序

先升级证据服务（跑迁移 `0007`）再切 agentd 的 `[telemetry.flows] record_version = "v2"`；
旧证据服务收到 v2 会整条 `unsupported_record_schema` 并整批 400。v1 / v2 可同时写入，
历史 v1 行继续可查（来源三字段按 `unknown` 返回）。

## 0.8.0 · 2026-12-17

### 新增（流量拓扑聚合查询）

- 新增 `GET /internal/flows/aggregate`：按 `(host_id, peer_addr, protocol, peer_port)` 聚合
  `in` / `out` 字节、包数、窗口数与首末出现时间，返回按总字节排序的 Top-N 边、时间桶与覆盖标记；
  供 field-web 流量拓扑图使用（单平面 `internet` / `full`，两个面不相加）。
- `min_bytes` 按边总字节隐藏低于阈值的小流量边（数量计入 `hidden_edges`，不丢数据，可展开）；
  `limit` 默认 200、最大 500；`bucket_seconds` 60..86400 且单次最多 1000 桶。
- `GET /internal/flows` 与 `GET /internal/flows/aggregate` 新增 `port`（源或宿任一侧命中）与
  `peer_port`（出站看 `dstport`、入站看 `srcport`）筛选，用于边下钻到明细窗口。

## 0.7.1 · 2026-12-14

### 修复（流记录累计计数不再扫分区表）

- **`GET /internal/flows/stats` 重新变快且不随历史数据增长**：以前的累计计数基线在进程启动后首次读时
  对 `flow_window` / `flow_nic_window` 做一次全表 `count(*) + max(ingested_at)`，数据到百万级后
  单次查询要数秒；一旦超过 BFF 的请求超时被取消，下一次轮询又会重试，最终拖满数据库、
  连证据读端点和写探针也超时（页面表现为「证据不可用」）。
- 现在写入成功时维护一张小表 `flow_ingest_state`（累计条数 + 最后一次写入时间），读取按租户
  只查一行；迁移 `0006` 会对已有数据回填一次，之后不再随历史行数变慢。
- 升级注意：本次迁移会一次性扫描历史流表回填计数，数据量越大启动耗时越久（只做一次）。

## 0.7.0 · 2026-12-11

### 新增（网卡全流量记录入库：`wist.nic_flow/v1` + 平面维度）

背景：网关的「指定网卡」面（`InterfaceFlow`，平台按主机配 `iface:<name>`）产出
`wist.nic_flow/v1` 记录。之前证据服务只认 `wist.host_flow/v1`，这类记录会被
`unsupported_record_schema` 整条拒收 —— 现场表现为「记录在数据面落盘、页面一条也查不到」。

- 写入接受两种 `record_schema`（字段集完全相同，由 `FlowPlane` 映射成平面）：
  `wist.host_flow/v1` → `internet`，`wist.nic_flow/v1` → `full`。
- `flow_window` 新增 `plane` 列（迁移 `0005`，老数据默认 `internet`），
  幂等唯一键改为 `… + plane + …`：同一张卡、同一五元组、同一窗口在两个面上是**两行**
  （采集共享、记录两份，**不得相加**）。
- 查询新增 `plane`：`internet`（**默认**，保持历史口径）/ `full` / `all`（仅列表）。
  `peers` 只接受 `internet` / `full`：两个面混在一起会把同一批字节算两遍。
- 返回行新增 `plane` 字段；新增 `(tenant_id, plane, window_start)` 索引。

### 升级顺序

先跑迁移再用新版本（迁移向后兼容：老版本写入会落默认 `internet`，唯一键多一列不影响老写入）。

## 0.6.1 · 2026-12-06

### 新增（流记录的入库计数端点）

- `GET /internal/flows/stats`：看板用的「流记录累计入库条数 + 最后一次写入时间」。
  与 `/internal/evidence/stats` 同一口径，但**不提供窗口计数**：`flow_window` 是窗口聚合表、
  重发是同键覆盖，没有 O(1) 的窗口 count，所以 `received` / `window_seconds` 恒为 null。
- 计数是进程内的（O(1)，秒级轮询不扫表）；每个租户的**第一次读**用一次
  `count(*)` + `max(ingested_at)` 对齐基线，之后写成功按实际行数累加。

## 0.6.0 · 2026-11-30

### 新增（主机流记录查询的两个筛选参数：`exclude` / `bytes_gt`）

- `GET /internal/flows` 新增 `exclude`：逗号分隔的 IP，源或宿命中任一地址的行不返回
  （逐项校验，非法 IP 回 400）。页面上的「排除 IP」从此真正生效 —— 之前参数发了但服务端
  不认识，表现为「填了没效果」。
- 新增 `bytes_gt`：只返回 `bytes` **严格大于**该值的行（非负整数，非法值回 400），
  用于滤掉握手 / 心跳这类小流量窗口。
- 两个筛选与已有筛选（`host_id` / `peer` / `direction` / `protocol`）可叠加；内存与 PG
  两套存储同口径，分页沿用同一组条件（offset 在过滤之后）。
- 接口层补 HTTP 级契约测试：参数解析、严格边界、叠加、非法值 400。

## 0.5.0 · 2026-11-28

### 新增（主机流记录的只读查询：`GET /internal/flows` + `GET /internal/flows/peers`）

写在写端口（0.4.0 的 `POST /internal/flows`），读在**读面**——两张监听不共用端口，
写端点不必为浏览器开一个“没有证书”的口子。设计要求见
`wist-design/doc/design/center/agent-flow-storage.md` §7。

- `GET /internal/flows?host_id=&since=&until=&peer=&direction=&protocol=&limit=&cursor=`：
  时间倒序的窗口行（`host_id / host_name / direction / protocol / 源宿地址与端口 /
  window_start / window_seconds / packets / bytes / truncated / partial_reason`）。
  缺省最近 1 小时，最长 31 天（超了 400，**不截断**）；默认 `limit=500`、最大 5000；
  `cursor` 是不透明串（P0 = 十进制 offset，与证据列表同口径）。
- `GET /internal/flows/peers?addr=&since=&until=&limit=`：谁连过这个地址 ——
  对端是源（`srcaddr`）算**入站**、是宿（`dstaddr`）算**出站**，按主机汇总条数与字节，
  按字节总和倒序。
- 行里带 `host_name` / `ifname` / `icmp_type` / `icmp_code` / `partial`：
  唯一键含 `ifname`（同一五元组在两块网卡上是两行，不回就解释不了重复行），
  ICMP / ICMPv6 没有端口（`srcport` / `dstport` 固定 `"0"`，type/code 单独给），
  `partial` 与 `partial_reason` 一起回（只有 reason 时“有没有不完整”看不出来）。
- 读面纪律与证据读完全一致：租户必须在调用方集合里（越界 404），未登记客户回空结果；
  筛选全部是可空绑定参数（静态语句），`peer` / `addr` 必须是合法 IP（否则 400 ——
  不把明显写错的输入变成空结果）。
- `FlowStore` 增加 `query` / `peers`（PG + 内存两套实现）。内存实现从「只记业务键」
  改成保留行，契约测试才能在没有 PG 时也验查询。
- PG 读路径补真机契约（`pg_flow_store.rs`）：跨分区 `order by`、可选筛选绑定、
  `count(*) filter` 与 `coalesce(sum(...))::bigint` 的解码。
- 读面的 scope 与证据读对齐：流量元数据要宽读权限（`evidence:read` / `evidence:admin`），
  按类型细分的 scope（`evidence:read:investigation_report`）不隐含流量可见性 → 404。
- `migrations/0004_flow_window_tenant_time.sql`：补 `(tenant_id, window_start desc)` 索引 ——
  不带 `host_id` 的时间窗查询只有分区裁剪可用，0003 的三条索引都以地址 / 主机开头，用不上。

## 0.4.0 · 2026-11-28

### 新增（主机流记录的落点：`POST /internal/flows` + `flow_window`）

主机流记录（`wist.host_flow/v1`）**不走** `/internal/evidence`：那条路径是「一份产物一个对象
+ 索引行」，而流是每主机每 60s 每五元组一条（百万级/天），按对象存会造出百万个小对象。
设计要求见 `wist-design/doc/design/center/agent-flow-storage.md`。

- `migrations/0003_flow_window.sql`：`flow_window` 按 `window_start` **天分区**，
  唯一键 = 记录规范 §7 的 11 段业务键 + `tenant_id`（`icmp_*` 用 `''` 占位以参与唯一约束）；
  三条查询索引（主机 / 源地址 / 目的地址 × 时间）。
- `POST /internal/flows`（写端口）：数据面原生形状
  `[{"cust_id": "c-001", "body": "{…HostFlowRecord…}"}]` —— `cust_id` 来自 OML 的
  `read(tenant_id)`（租户绑定），`body` 是契约对象的 **JSON 文本**（数据面不拆字段）；
  手工补投直接给对象也接受。
- 校验：未登记客户 → `flow_customer_unregistered`（部署错，优先于逐条校验）；
  `body` / `record_schema` / 窗口自洽 / 协议方向闭集 → `flow_record_invalid` + 逐条原因。
  **整批拒**，不写一半。上限 4 MiB / 4096 条（超过就 400，不截断）。
- 幂等：`on conflict (11 段键 + tenant) do update` —— 记录是**窗口聚合值**，重发覆盖、
  不累加；分区由写入端按需创建（并发撞 `42P07` 视为成功）。
- `/healthz` 的 cell 清单新增 `flows` 字段（`postgres` / `memory`）：现场一眼看出
  "是不是只落了内存"。
- `FlowStore` 与索引层**共用同一个客户库连接池**（不额外占 `max_connections`）。

### 兼容

- 旧版本只读 `evidence_artifact`：新表是加性的，老数据与老接口行为不变；
- 未接 `/internal/flows` 的站点不需要任何动作（不调就不写）。

## 0.3.3 · 2026-11-15

- **自检探针不再算进看板与列表**（现场症状：概览页「累计 986 条」，证据页却是「没有匹配的证据」）：
  探针 5 分钟一条写进同一个客户，而列表是**取完一页之后**才跳过 `_probe` 行，
  于是最新 50 条永远全是探针，真证据一条也上不了第一页。现在：
  - `stats`（累计 / 窗口量）在 SQL 层排除 `_probe`：看板报的是「外面的数据进来多少」；
  - 列表在**查询层**排除（`ListFilter::exclude_subject`）：探针不占页面名额，分页也不会空转；
  - 累计计数器不再给探针写记账（否则种子排除了、增量还在加）。
- **探针清理修好了**（它以前是空转）：旧逻辑「取最新一页、页内没有过期行就收工」，
  而一页 200 条 × 5 分钟 ≈ 16.7 小时 < 24 小时保留期 —— 永远够不到边界，
  探针行只增不减（现场 3 天 983 行，把真证据越推越远）。新增 `Index::expired`，
  从**最旧**端取，每次都能推进。

## 0.3.2 · 2026-11-15

- **`/internal/evidence/stats` 加上 `total`（累计写入条数）**：看板要秒级刷新，而每次都
  `count(*)` 会随表长变成反复扫表。改成进程内按租户的计数器：写成功 +1、记最后一次写入
  时间，读只读两个原子量；每个租户**第一次读**用一次 `count(*)` 对齐基线（取 `max`，
  不抹掉刚计过的写）。响应变成 `{window_seconds, received, total, last_at_ms}`。
- **`window_seconds=0` = 只看累计**：不算窗口、不做 count（`window_seconds` / `received`
  为 null）。概览页的实时轮询走这条。
- 计数只认真正写进去的行：重投（duplicate）不计。

## 0.3.1 · 2026-11-15

- **新增 `GET /internal/evidence/stats?window_seconds=`（看板用）**：返回窗口内落库条数与
  最后一条的 `stored_at`（`{received, last_at_ms}`）。看板要回答的是「数据有没有进来」，
  而探活只证明端口通。不返回任何正文；按调用方身份里的租户聚合，未登记租户给全 0
  （与列表同一个口径，不泄露存在性）。索引两端（`memory` / `postgres`）都实现了同一个
  `count(*) + max(stored_at)`，不需要翻页凑数。

## 0.3.0-alpha · 2026-11-12

**不向后兼容**：默认存储后端已移除。旧配置必须把顶层 `[index]` / `[objects]`
改写成至少一个 `[[storage.cell]]`（每个 cell 自带 `[storage.cell.index]` +
`[storage.cell.objects]`），否则进程启动直接失败。

- **去掉默认后端**：一个进程只按客户 cell 路由，数据不会再有可能落进“没人用的默认库”。
  单客户站点也必须显式登记一个 cell（示例见 `wist-evidence.example.toml`）。
- **未登记客户写请求回 400 `evidence_customer_unregistered`**：不再静默落 fallback，
  接入方一眼能看出是 cells 清单 / 网关 `tenant_id` 没对上；重试无用，不会进 rescue 反复投。
- **读路径不泄露存在性**：未登记租户的列表为空、按 key 读 404、探针清理返回 0。
- **写探针每客户一份**：每个已登记 cell 各探一条，全部成功才算健康；失败日志点名 cust_id。
  探针清理也按客户逐个扫。
- **`/healthz` 永远回显客户清单**：`cells: [{cust_id, index, objects}]`（不含连接串 / 口令），
  `objects.kind` 在客户后端不一致时回 `mixed`，读端据此保守走代理读。

## 0.2.0 · 2026-11-11

- **多客户：客户级存储路由（`[[storage.cell]]`）**。一个进程可以同时服务多个客户，
  每个客户落**独立的 PG 与独立的对象目录**；写入按请求 body 里的 `cust_id` 分流，
  读按 `x-evidence-tenant` 分流。未登记的 `cust_id` 落 default 并打 WARN（不丢数据）。
  - 不配 `[[storage.cell]]` 时行为与 0.1.x **完全一致**（单后端），升级无感。
  - `[[storage.cell]]` 的 `[storage.cell.index]` / `[storage.cell.objects]` 都是**必填**：
    静默继承 default 会让两个客户写进同一个库，比启动失败难查得多。
  - 重复的 `cust_id`、路径穿越形态的 `cust_id` 在启动期直接拒。
  - `/healthz` 多一个 `cells: [cust_id, …]`，现场能一眼看出路由表。
- 存储后端抽象（`infra::Backends`）替代单 `Index` + `ObjectStore`：
  `service` 的读写、探针清理都按客户取后端；`EvidenceService::new` 保持原签名（单后端）。


## 0.1.16 · 2026-11-10

- **读端点最小鉴权（`[read] service_token`）**：配了就必须带
  `x-evidence-service-token`；没带 / 不对一律 401。
  原因：P0 的身份头（`x-evidence-tenant` / `x-evidence-scopes`）是**调用方自述**，
  边界只有网络隔离 —— 内网里任何进程改个头就能读任何租户。
- **没配 token 时保持旧行为**并打一条启动警告（`warn`）：现有部署升级不会被拒，
  但日志里会直接给出待办。写端点（sink）本轮不变。
- 比较用常量时间，不长短泄露。

## 0.1.15 · 2026-11-09

- **读端点可以用调查命令 id（`cmd_id`）定位**：`GET /internal/evidence/{id}`、
  `POST /internal/evidence/{id}:presign`、`GET /internal/evidence/{id}/content` 的
  `{id}` 先当 `artifact_id` 找，找不到再当 `command_id` 找。
  发起调查的人手里只有 `cmd_id`（证据 id 是不透明的、也不该由人转抄），
  之前只能先列一遍索引再从行里取 `artifact_id`。两套 id 指向同一行，
  租户 / scope / 敏感度 / 保留期闸全部不变；跨租户仍然 404。
- 索引新增 `find_by_command`（PG 按 `command_id` + `reported_at desc limit 1`；
  同命令多行时取最近写入的一行）。

## 0.1.14 · 2026-11-06

- **`/healthz` 自述对象后端**：读写两张监听都回 `"objects": {"kind": "file"|"s3"}`。
  上游（console / 页面）据此决定正文怎么读：本地文件存储没有预签名 URL，直接代理读，
  不必先发一个必然 501 的 `:presign`。新增字段，老调用方不受影响。

## 0.1.13 · 2026-11-05

- 无代码变更：**仅为把镜像同步到 TCR** 而重发。0.1.12 的 tag 早于 release 工作流
  增加 TCR 推送，所以 `dy-sec.tencentcloudcr.com/cloud/wist-evidence:v0.1.12-alpha` 一直不存在
  —— 栈切到 TCR 时就是 `manifest unknown`。之后的版本两个源（ghcr / TCR）同进退。

## 0.1.12 · 2026-11-05

- **写入契约简化成三个字段**：`{cust_id, cmd_id, content}`（可选 `subject`）。
  数据面不再构造信封，也不用学 `kind` / `schema` / `sensitivity`（取部署默认值）。
  `cust_id` 同时就是租户：对象键第一段、索引分区列都用它。
- **写端点不再校验身份**（内网可信），HTTPS 双向认证在 P1 接管。站点 token 表、
  `[sink].auth`、旧信封（`IVSREP`）整条路都删掉了。
- 新增**写探针**：每 5 分钟往自己的写端点投一条真证据，验「路由 → 对象 → 索引」，
  结果在 `/healthz` 的 `probe` 块里；探针产物按 `_probe` 标记，过期每小时清一次，
  且不出现在证据列表里。
- `objects.kind` / `objects.bucket` 支持 `${VAR}`：用 `EVIDENCE_STORE_KIND=file|s3`
  切存储不用改配置文件；file 模式下解析不出的 COS 占位符会被忽略（s3 仍 fail-closed）。

## 0.1.11 · 2026-11-04

- `[sink].listen_addr` 与 `[read].listen_addr` 支持 `${VAR}` 展开（与其它字段同口径）。
  容器里可以由编排决定端口，不必把 `8443` 同时写进配置、compose 健康检查和上游 `base_url`。
  未解析仍然 fail-closed（报 `unresolved environment variable`，不会把字面占位符当地址去 bind）。

## 0.1.10 · 2026-11-04

- 新增 `GET /internal/evidence/{artifact_id}/content`：**代理读正文**（设计稿 §7.2 预留的那条）。
  可见性判断与元数据读一致（跨租户 / 低敏感度 / 已过期 → 404）；对象层是 zstd 压缩的，
  服务解压后回原文（`application/json`、`cache-control: no-store`、`nosniff`）。
  本地文件存储（`objects.kind = file`）没有预签名 URL，这是它**唯一**的读正文通路。
- 索引里有、对象没了 → `502 evidence_read_failed`（不当成「证据不存在」），细节只进日志。
- 每次代理读记一行 `evidence_content` 审计日志（与 `evidence_presign` 同口径）。
- 补 3 个契约测试：原文回读、跨租户/不存在 404、对象消失 502。

## 0.1.9 · 2026-11-04

- 5xx 响应体不再回显后端原文：`evidence_write_failed` / `evidence_read_failed` 现在只回一句
  通用文案，具体原因（宿主绝对路径、errno、桶名）只进 `log::error!`。
  之前持有效 token 的调用方可以从 502 正文里读出目录结构与磁盘状态。
- 补两条回归测试：写/读两侧的后端失败都不泄露路径与 errno。

## 0.1.8 · 2026-11-04

本轮是对象存储的「写完再读一遍」：6 轮独立评审后的修正 + 补齐测试（31 → 57 个）。

修正（均为本地文件后端的行为）：

- `FileObjectStore::open` 真正做到启动即失败：空 `dir`、路径是普通文件、目录不可写都在启动时报错
  （之前 `create_dir_all` 对已存在目录只做 stat，只读挂载要到第一次写入才 502）。
  `root` 统一 canonicalize，启动日志里的落点变绝对路径。
- 临时文件改成**每次写唯一**（`.<name>.partial-<pid>-<nanos>`）。旧实现用
  `with_extension("partial")`，同键并发写会踩同一个临时文件。
- 正文与 `.meta.json` 都走「tmp + `sync_all` + rename」，失败不留半截文件，
  也不再出现「sidecar 截断」这种静默损坏。
- 根目录消失（卷卸载 / 误删）不再答成 `Ok(None)`：那是存储故障，不是「对象不存在」；
  也不会在容器层悄悄重建一个重启即丢的目录。
- 新增 `StoreError::InvalidKey`：非法键（`..`、绝对路径、空段）不再伪装成后端故障。
  写路径回 `400 evidence_object_key_invalid`（不重试），读路径回后端错误。
- 配置：`objects.bucket` 必须非空；`resolve` 出错带上配置路径；
  `objects.kind = memory` 的报错补一句「0.1.7 起已取消」。
- systemd unit 补 `StateDirectory` / `WorkingDirectory` / `ReadWritePaths`：
  裸机按默认 `file` 模式跑时不会再因只读根目录起不来。

测试（新增 26 个）：

- 文件后端：二进制正文回读、空正文 vs 不存在、sidecar 逐字段、同键覆盖、
  重启（drop 后重开）仍可读、无 `.partial` 残留、6 种非法键、目录/根目录消失、
  并发写不同键与同键不撕裂。
- 契约（file 后端首次有端到端覆盖）：正文落盘能解压回原文、七字段与索引行一致、
  重投不写第二个对象、supersede 保留旧对象、`:presign` 回 501 且不泄露路径、
  不存在的 artifact 仍是 404；另用恒失败的后端验「对象失败不留索引行」与
  「非法键 400 / 后端故障 502」的分级。
- 配置：空白 `dir`、s3 缺 endpoint/region、空 `bucket`、相对 `dir` 原样保留。

## 0.1.7 · 2026-11-04

- 对象存储改成**两种模式**，去掉可部署的「内存」档（正文丢了就再也要不回来）：
  - `objects.kind = "file"`（默认）：正文落本地目录 `<objects.dir>/<键>`，
    同目录 `<键>.meta.json` 存元数据；重启不丢，测试与现场核对直接看文件。
  - `objects.kind = "s3"`：S3 兼容桶（腾讯 COS / MinIO），行为不变。
- 本地文件模式**不支持预签名**（没有外部可直连的桶）：`:presign` 回
  `501 evidence_presign_unsupported` 并说明正文在哪里；要签名 URL 就切 `s3`。
- 写入先写临时文件再 `rename`，半截文件不会被当成完整对象读到；对象键再做一次
  路径穿越拒绝（`..`、绝对路径、空段）。
- **不兼容**：`objects.kind = "memory"` 现在启动即报错（允许值 `file|s3`）。

## 0.1.6 · 2026-11-04

- 写端点新增 **Basic 认证**：`username` = 站点 token（`password` 留空）。
  这是给 warp-parse http 连接器用的 —— 它只有 `username` / `password` 两个稳定字段，
  不依赖 header 值的 `${VAR}` 展开；`Bearer` 继续支持。
- 文档补齐写入契约：请求形状、字段缺省、幂等语义、错误码，以及可直接 copy 的 wparse
  连接器 / sink 分组位置（见 `wist-console-stack/examples/warp-parse/`）。

## 0.1.5 · 2026-11-02

- 镜像构建改用 `wist-gateway` 的同一套做法：release 流水线按平台**原生**编译二进制，
  镜像只打包 `docker/amd64` / `docker/arm64`，不再在镜像内编译（QEMU 下编 sqlx / aws-sdk 极慢）。
- 运行镜像改为 `ubuntu:24.04` + `busybox-static`（不再依赖 `busybox:stable` 的 glibc 版本），
  uid 固定 10001。
- GitHub Release 继续附带三个平台的原生二进制 tarball。

## 0.1.4 · 2026-11-02

- 修正运行时镜像：`busybox:stable` 现在要求 glibc 2.38，而 debian bookworm 只有 2.36，
  容器内健康检查会直接报 `GLIBC_2.38 not found`；改用静态的 `busybox:stable-musl`。
- 运行时阶段不装任何包（复制 CA），没有外网的环境也能构建镜像。

## 0.1.3 · 2026-11-02

- 修正镜像构建：`gx adm v_patch` 只改 `Cargo.toml`，`Cargo.lock` 未同步，`--locked` 直接失败；
  已同步锁文件，并让 CI 也带 `--locked`，同类漂移以后在 CI 就会暴露。

## 0.1.2 · 2026-11-02

- `[sink.tokens]` 的**键**也支持 `${SEC_...}`：站点 token 不再需要以明文写进配置文件
  （值仍是租户 / 客户声明）。展开后仍含占位符则启动失败（fail-closed）。

## 0.1.1 · 2026-11-02

- 新增 `GET /internal/evidence` 列表接口：时间倒序，支持 `kind` / `subject_id` / `since` 筛选；
  列表同样受 scope、`max_sensitivity`、状态与保留期约束，跨租户返回空列表（不泄露存在性）。
- 发布镜像（ghcr，`linux/amd64` + `linux/arm64`），供计算区 stack 按固定 tag 拉取；
  Dockerfile 改为多阶段镜像内构建（与 `wist-atlas` 同构），不再依赖 `dist/`。

## 0.1.0 · 2026-11-02

首个骨架：证据服务 P0（索引 + sink 写入 + 元数据读 + 短签名）。

- 写端点按数据面 `http_sink` 的记录形状收（单对象 / 数组），站点 token 映射租户；
- 幂等：同 `(tenant, kind, subject, dedupe_key)` 同 `sha256` 的重投回 `200` + 同一 `artifact_id`；
- 跨租户 / 低敏感度 / 已过期一律 `404`；预签名夹到 60s 且只签单个对象；
- 对象带 7 个自描述元数据字段，索引可由此重建；
- 索引与对象均可在内存实现上跑契约测试；`pg` / `s3` feature 提供 Postgres 与 COS(S3 兼容) 实现。
