-- 跨主机的时间窗查询（`GET /internal/flows` 不带 `host_id` 的那些）只有分区裁剪可用：
-- 0003 的三条索引都以 `host_id` / `srcaddr` / `dstaddr` 开头，按 `(tenant_id, window_start)`
-- 过滤时用不上，一个时间窗要扫到分区末尾才凑够 `limit` 行。
--
-- 放在分区父表上，PG 11+ 会把索引传播到之后创建的分区（与 0003 同一做法）。
create index if not exists flow_window_tenant_time
  on flow_window (tenant_id, window_start desc);
