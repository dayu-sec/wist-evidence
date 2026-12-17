-- v2 连接来源字段（`wist.host_flow/v2` / `wist.nic_flow/v2`）：
--
--   - `traffic_role` / `instigated_by` / `initiated_direction` 在 v2 恒出现，
--     v1 历史行按 `unknown` 处理（列默认值就是 `unknown`，读侧不折叠到任何一侧）；
--   - `tcp_flags` 仅当有握手证据（`syn` / `syn+ack`）时出现，无证据为 null。
--
-- 不重建分区、不改唯一键：来源字段是同一窗口行的属性，不参与幂等键。
-- 在分区父表上 `add column` 会自动传播到已有分区（PG 11+ 的 partitioned table）。
-- 必须 `if not exists`：迁移可能与回滚后的重跑竞争。

alter table flow_window
  add column if not exists traffic_role        text not null default 'unknown',
  add column if not exists instigated_by       text not null default 'unknown',
  add column if not exists initiated_direction text not null default 'unknown',
  add column if not exists tcp_flags           text;

alter table flow_nic_window
  add column if not exists traffic_role        text not null default 'unknown',
  add column if not exists instigated_by       text not null default 'unknown',
  add column if not exists initiated_direction text not null default 'unknown',
  add column if not exists tcp_flags           text;
