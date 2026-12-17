-- 内网关注流会话记录（`wist.internal_flow/v1`，issue #68）的独立表。
--
-- 与 `flow_window` / `flow_nic_window` 的 60 秒窗口聚合不同：一条记录覆盖一条连接的
-- 一个方向（`first_seen` / `last_seen`、`bytes` / `packets`），带命中的规则 `rule_id`
-- 与连接来源字段（`traffic_role` / `instigated_by` / `initiated_direction` / `tcp_flags`）。
--
-- 独立表而不是复用 `flow_window`：字段集不同（没有窗口长度，多出规则与首末时间），
-- 且内网关注不能计入公网指标/平面口径。
--
-- 分区按 `first_seen` 天粒度；分区由写入端按需创建（`internal_flow_session_pYYYYMMDD`）。
-- 幂等键 = 租户 + 采集器 + 网卡 + 规则 + 方向/协议/五元组/icmp + `first_seen`；
-- 重发同一会话（边界重复/重试）是覆盖，不是新增。`first_seen` 进键是为了避免
-- 五元组复用把新旧两条会话合成一条。

create table if not exists internal_flow_session (
  tenant_id             text        not null,
  collector_instance_id text        not null,
  ifname                text        not null,
  ifindex               integer     not null,
  if_mac                text,
  host_id               text        not null,
  host_name             text,
  kernel                text,
  local_addrs           jsonb       not null default '[]'::jsonb,
  source                text        not null,
  coverage              text        not null,
  capture               text        not null,
  rule_id               text        not null,
  direction             text        not null,   -- in | out
  protocol              text        not null,   -- 6 | 17 | 1 | 58
  srcaddr               text        not null,
  srcport               text        not null,
  dstaddr               text        not null,
  dstport               text        not null,
  icmp_type             text        not null default '',
  icmp_code             text        not null default '',
  traffic_role          text        not null,   -- endpoint | forwarded | unknown
  instigated_by         text        not null,   -- local | remote | unknown
  initiated_direction   text        not null,   -- in | out | unknown
  tcp_flags             text,                   -- syn | syn+ack | null
  first_seen            timestamptz not null,
  last_seen             timestamptz not null,
  packets               bigint      not null,
  bytes                 bigint      not null,
  wire_bytes            bigint,
  wire_bytes_source     text        not null,
  skb_count             bigint,
  gso_skb_count         bigint,
  truncated             boolean     not null default false,
  dropped               integer     not null default 0,
  partial               boolean     not null default false,
  partial_reason        text,
  ingested_at           timestamptz not null default now(),
  unique (tenant_id, collector_instance_id, ifname, rule_id, direction, protocol,
          srcaddr, srcport, dstaddr, dstport, icmp_type, icmp_code, first_seen)
) partition by range (first_seen);

-- 三条查询路径：按主机看会话、按对端地址查、跨主机时间窗。
create index if not exists internal_flow_session_host_time
  on internal_flow_session (tenant_id, host_id, first_seen desc);
create index if not exists internal_flow_session_src_time
  on internal_flow_session (tenant_id, srcaddr, first_seen desc);
create index if not exists internal_flow_session_dst_time
  on internal_flow_session (tenant_id, dstaddr, first_seen desc);
create index if not exists internal_flow_session_tenant_time
  on internal_flow_session (tenant_id, first_seen desc);
