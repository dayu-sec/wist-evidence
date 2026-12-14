-- 流记录的累计写入计数（`GET /internal/flows/stats` 的 O(1) 基线）。
--
-- 之前每次进程启动后的首次读取都要 `count(*) + max(ingested_at)` 扫两张分区表，
-- 百万级行数下单次查询就要数秒；超过 BFF 超时后请求被取消、seed 不落地，
-- 每 3 秒轮询会反复重扫，最终拖垮连接池（连带证据读端点超时）。
-- 改成独立小表：写入成功按 accepted 累加，读只按租户主键取一行。
-- 迁移时对历史行回填一次（唯一一次全表聚合）。

create table if not exists flow_ingest_state (
  tenant_id text primary key,
  total     bigint not null default 0,
  last_at   timestamptz
);

insert into flow_ingest_state (tenant_id, total, last_at)
select tenant_id, count(*)::bigint, max(ingested_at)
from (
  select tenant_id, ingested_at from flow_window
  union all
  select tenant_id, ingested_at from flow_nic_window
) combined
group by tenant_id
on conflict (tenant_id) do update
  set total = greatest(flow_ingest_state.total, excluded.total),
      last_at = greatest(flow_ingest_state.last_at, excluded.last_at);
