//! 流记录分区的保留清理：启动时先扫一遍，之后定时按 `retention_days` 删除过期分区。
//!
//! `flow_window` / `flow_nic_window` / `internal_flow_session` 都是按 UTC 天分区的表；
//! 流数据量最大，行级 `DELETE` 会拖垮 vacuum，所以只按天 `DROP TABLE` 整个历史分区。
//! 作业只做后端清理，不参与写路径：某个分区删除失败只记日志，下一轮再试，不影响写入。

use std::sync::Arc;
use std::time::Duration;

use chrono::{Days, NaiveDate, Utc};

use crate::service::EvidenceService;

/// 计算需要删除的分区截止日：删除日期 `<= cutoff` 的分区。
///
/// 分区粒度是 UTC 天；`retention_days = 7` 表示保留今天及之前 6 天
/// （today - 7 及更早的分区被删除）。`retention_days = 0` 没有合法截止日，
/// 返回 `None`（调用方不得据此删除任何分区）。
pub fn retention_cutoff_day(today: NaiveDate, retention_days: u64) -> Option<NaiveDate> {
    if retention_days == 0 {
        return None;
    }
    today.checked_sub_days(Days::new(retention_days))
}

/// 流记录分区的保留清理器。
pub struct FlowRetentionRunner {
    service: Arc<EvidenceService>,
    retention_days: u64,
    interval: Duration,
}

impl FlowRetentionRunner {
    pub fn new(service: Arc<EvidenceService>, retention_days: u64, interval: Duration) -> Self {
        Self {
            service,
            retention_days,
            interval,
        }
    }

    /// 常驻循环：启动时立即执行一次，之后每 `interval` 执行一次。
    pub async fn run(self) {
        let mut ticker = tokio::time::interval(self.interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            self.purge_now().await;
        }
    }

    /// 按当前 UTC 日期执行一轮清理，返回被删除的分区总数（仅 PG 后端有分区）。
    pub async fn purge_now(&self) -> usize {
        self.purge_for_day(Utc::now().date_naive()).await
    }

    /// 按给定日期执行一轮清理（测试可注入日期）。
    pub async fn purge_for_day(&self, today: NaiveDate) -> usize {
        let Some(cutoff_day) = retention_cutoff_day(today, self.retention_days) else {
            log::warn!(
                "flow_retention_skipped: retention_days={} gives no valid cutoff",
                self.retention_days
            );
            return 0;
        };

        let customers: Vec<String> = self
            .service
            .backends()
            .cell_ids()
            .into_iter()
            .map(str::to_string)
            .collect();
        let mut dropped_total = 0usize;
        for cust_id in customers {
            let Some(store) = self.service.backends().flows_for(&cust_id).cloned() else {
                continue;
            };
            match store.purge_expired_partitions(cutoff_day).await {
                Ok(dropped) => {
                    if !dropped.is_empty() {
                        dropped_total += dropped.len();
                        log::info!(
                            "flow_retention_purged cust_id={cust_id} cutoff={cutoff_day} dropped={} partitions={}",
                            dropped.len(),
                            dropped.join(",")
                        );
                    }
                }
                Err(err) => {
                    log::warn!(
                        "flow_retention_purge_failed cust_id={cust_id} cutoff={cutoff_day}: {err}"
                    );
                }
            }
        }
        if dropped_total > 0 {
            log::info!("flow_retention_purged_total cutoff={cutoff_day} dropped={dropped_total}");
        }
        dropped_total
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    use crate::domain::{FlowRecordIn, RECORD_SCHEMA_V1};
    use crate::infra::{
        Backend, Backends, FlowStore, MemoryFlowStore, MemoryIndex, MemoryObjectStore,
    };

    fn day(year: i32, month: u32, d: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(year, month, d).expect("valid date")
    }

    fn ts(year: i32, month: u32, d: u32) -> i64 {
        day(year, month, d)
            .and_hms_opt(12, 0, 0)
            .expect("time")
            .and_utc()
            .timestamp()
    }

    fn flow_record(start: i64) -> FlowRecordIn {
        serde_json::from_value(json!({
            "record_schema": RECORD_SCHEMA_V1,
            "source": "host_ebpf",
            "coverage": "host_partial",
            "capture": "tc_egress",
            "collector_instance_id": "agent-host-1",
            "host_id": "host-1",
            "ifname": "eth0",
            "ifindex": 2,
            "local_addrs": ["10.118.0.14"],
            "direction": "out",
            "protocol": "6",
            "srcaddr": "10.118.0.14",
            "dstaddr": "1.1.1.1",
            "srcport": "50000",
            "dstport": "443",
            "start": start,
            "end": start + 60,
            "window_seconds": 60,
            "packets": 13,
            "bytes": 1460,
            "wire_bytes_source": "unavailable",
            "truncated": false,
            "dropped": 0
        }))
        .expect("flow record")
    }

    fn service_with_flows(flows: Arc<MemoryFlowStore>) -> Arc<EvidenceService> {
        Arc::new(EvidenceService::with_backends(
            Arc::new(Backends::from_one(
                "c-001",
                Backend {
                    index: Arc::new(MemoryIndex::new()),
                    objects: Arc::new(MemoryObjectStore::new()),
                    flows,
                    bucket: "wist-evidence-test".to_string(),
                },
            )),
            Vec::new(),
            4 * 1024 * 1024,
        ))
    }

    #[test]
    fn retention_cutoff_keeps_today_and_the_previous_days() {
        // 保留 7 天：today=12-22 → 删 <= 12-15，留 12-16..12-22。
        assert_eq!(
            retention_cutoff_day(day(2026, 12, 22), 7),
            Some(day(2026, 12, 15))
        );
        // 保留 1 天：删 <= 昨天，只留今天。
        assert_eq!(
            retention_cutoff_day(day(2026, 12, 22), 1),
            Some(day(2026, 12, 21))
        );
        // 保留 30 天：删 <= 11-22，留 11-23..12-22（正好 30 个 UTC 日）。
        assert_eq!(
            retention_cutoff_day(day(2026, 12, 22), 30),
            Some(day(2026, 11, 22))
        );
    }

    #[test]
    fn zero_retention_has_no_cutoff() {
        assert_eq!(retention_cutoff_day(day(2026, 12, 22), 0), None);
    }

    #[test]
    fn huge_retention_does_not_underflow() {
        assert_eq!(retention_cutoff_day(day(2026, 12, 22), u64::MAX), None);
    }

    #[tokio::test]
    async fn runner_uses_the_configured_retention_window() {
        let flows = Arc::new(MemoryFlowStore::new());
        flows
            .insert_batch(
                "c-001",
                &[flow_record(ts(2026, 12, 15)), flow_record(ts(2026, 12, 16))],
            )
            .await
            .expect("seed flows");
        let runner = FlowRetentionRunner::new(
            service_with_flows(flows.clone()),
            7,
            Duration::from_secs(3600),
        );

        // 7 天：today=12-22 → cutoff=12-15，删 12-15、留 12-16。
        assert_eq!(runner.purge_for_day(day(2026, 12, 22)).await, 0);
        let stats = flows.stats("c-001").await.expect("stats");
        assert_eq!(stats.total, 1, "只应保留 12-16 之后的记录");
    }

    #[tokio::test]
    async fn runner_with_zero_retention_never_deletes_records() {
        let flows = Arc::new(MemoryFlowStore::new());
        flows
            .insert_batch("c-001", &[flow_record(ts(2026, 1, 1))])
            .await
            .expect("seed flows");
        let runner = FlowRetentionRunner::new(
            service_with_flows(flows.clone()),
            0,
            Duration::from_secs(3600),
        );

        assert_eq!(runner.purge_for_day(day(2026, 12, 22)).await, 0);
        let stats = flows.stats("c-001").await.expect("stats");
        assert_eq!(stats.total, 1, "retention_days=0 不得删除任何数据");
    }
}
