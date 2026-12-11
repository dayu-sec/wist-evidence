-- 网卡全流量记录（`wist.nic_flow/v1`）的独立窗口表。
--
-- 为什么**不**在 `flow_window` 上加一列平面：
--   * 唯一键必须含平面（同一张卡、同一五元组、同一窗口在两个面上是两行），
--     而 `flow_window` 是按天分区的千万级表 —— 重建唯一约束要给**每个已存在的分区**
--     建索引并持锁，代价与风险都落在一次普通升级上；
--   * 回滚也不安全：旧版本的 `on conflict (...)` 列集是 11 段业务键，迁移后就再也对不上
--     任何唯一约束（PG 会报 `no unique or exclusion constraint matching`），
--     旧版二进制写不进 flow。
--
-- 独立表把两件事都避开了：`flow_window` 原样不动（旧版继续可写、可回滚），
-- 新版按记录版本把行分流到两张表；`plane=all` 查询用 `union all` 拼。
--
-- 形状与 `flow_window` **刻意保持一致**（同一份契约对象），分区与索引也同构。

create table if not exists flow_nic_window (
  tenant_id             text        not null,
  collector_instance_id text        not null,
  ifname                text        not null,
  direction             text        not null,   -- in | out
  protocol              text        not null,   -- 6 | 17 | 1 | 58
  srcaddr               text        not null,
  srcport               text        not null,
  dstaddr               text        not null,
  dstport               text        not null,
  icmp_type             text        not null default '',
  icmp_code             text        not null default '',
  window_start          timestamptz not null,
  window_seconds        integer     not null,
  host_id               text        not null,
  host_name             text,
  ifindex               integer     not null,
  if_mac                text,
  local_addrs           jsonb       not null default '[]'::jsonb,
  kernel                text,
  packets               bigint      not null,
  bytes                 bigint      not null,
  wire_bytes            bigint,
  skb_count             bigint,
  gso_skb_count         bigint,
  truncated             boolean     not null default false,
  dropped               integer     not null default 0,
  partial               boolean     not null default false,
  partial_reason        text,
  coverage              text        not null,
  source                text        not null,
  capture               text        not null,
  ingested_at           timestamptz not null default now(),
  unique (tenant_id, collector_instance_id, ifname, direction, protocol,
          srcaddr, srcport, dstaddr, dstport, icmp_type, icmp_code, window_start)
) partition by range (window_start);

-- 与 `flow_window` 同一组查询路径（按主机看时间线、按对端反查、跨主机时间窗）。
create index if not exists flow_nic_window_host_time
  on flow_nic_window (tenant_id, host_id, window_start desc);
create index if not exists flow_nic_window_src_time
  on flow_nic_window (tenant_id, srcaddr, window_start desc);
create index if not exists flow_nic_window_dst_time
  on flow_nic_window (tenant_id, dstaddr, window_start desc);
create index if not exists flow_nic_window_tenant_time
  on flow_nic_window (tenant_id, window_start desc);
