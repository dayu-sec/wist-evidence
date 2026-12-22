//! 主机流记录的写入：按客户落到各自的 PG（`flow_window` 天分区表）。
//!
//! 三条不变量：
//!
//! 1. **分区按需创建**：`window_start::date` 决定分区名（`flow_window_pYYYYMMDD`）。
//!    并发写同一天的两个批次会撞 `CREATE TABLE` 竞态，`42P07` 当作成功（另一个请求已经建好）。
//! 2. **幂等靠唯一约束**：`on conflict (11 段业务键 + tenant) do update`，**覆盖**而不是累加
//!    —— 记录里是窗口聚合值，重发同一窗口的唯一正确语义就是覆盖。
//! 3. **失败只有一种**：后端错。字段级的错在 [`FlowRecordIn::validate`] 就挡住了，
//!    到这里再报"某条不合法"说明校验漏了一步，按后端错处理更诚实。

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};

use crate::domain::flow::{
    FlowAggregatePage, FlowAggregateQuery, FlowBucketRow, FlowCoverage, FlowEdgeRow, FlowPeerRow,
    FlowPlane, FlowQuery, FlowRecordIn, FlowRow, ORIGIN_UNKNOWN,
};
use crate::domain::internal_flow::{
    InternalFlowQuery, InternalFlowRecordIn, InternalFlowRow, RECORD_SCHEMA_INTERNAL_V1,
};

#[derive(Debug)]
pub enum FlowError {
    Backend(String),
}

impl std::fmt::Display for FlowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Backend(message) => write!(f, "flow store error: {message}"),
        }
    }
}

impl std::error::Error for FlowError {}

/// 一次批量写入的结果。`accepted` 是**写进去的行数**（含覆盖），`partitions` 是这次新建的分区数。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FlowWriteOutcome {
    pub accepted: usize,
    pub partitions: usize,
}

/// 看板用的存储基线：累计写入条数 + 最后一次入库时间。
///
/// PG 实现落在小表 `flow_ingest_state`（写入累加、读取按租户主键 O(1)），
/// 不再扫分区表；内存实现按现有行现场统计（只给测试用）。
#[derive(Debug, Clone, Copy, Default)]
pub struct FlowStoreStats {
    pub total: u64,
    pub last_at_ms: Option<i64>,
}

#[async_trait]
pub trait FlowStore: Send + Sync {
    /// 自述用（`/healthz` 的客户清单）：`postgres` / `memory`。
    fn kind(&self) -> &'static str;

    /// 批量写入一个客户的窗口记录。
    async fn insert_batch(
        &self,
        tenant_id: &str,
        records: &[FlowRecordIn],
    ) -> Result<FlowWriteOutcome, FlowError>;

    /// 批量写入内网关注会话记录（`wist.internal_flow/v1`）。
    async fn insert_internal_batch(
        &self,
        tenant_id: &str,
        records: &[InternalFlowRecordIn],
    ) -> Result<FlowWriteOutcome, FlowError>;

    /// 内网关注会话的时间倒序查询（按时间窗重叠：`last_seen >= since && first_seen < until`）。
    async fn query_internal(
        &self,
        tenant_id: &str,
        filter: &InternalFlowQuery,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<Vec<InternalFlowRow>, FlowError>;

    /// 累计写入条数 + 最后一次入库时间（看板用）。PG 实现 O(1)，不扫分区表。
    async fn stats(&self, tenant_id: &str) -> Result<FlowStoreStats, FlowError>;

    /// 删除所有分区日期 `<= cutoff_day` 的历史流记录分区，返回被删除的分区表名。
    ///
    /// 分区按 UTC 天命名（`flow_window_pYYYYMMDD` / `flow_nic_window_pYYYYMMDD` /
    /// `internal_flow_session_pYYYYMMDD`）。只删完整过期的历史分区，不碰当天与未来。
    /// 内存实现按同样的日期口径清掉记录并返回空列表（它没有物理分区）。
    async fn purge_expired_partitions(
        &self,
        cutoff_day: NaiveDate,
    ) -> Result<Vec<String>, FlowError>;

    /// 时间倒序查询（`cursor` 是**不透明**字符串，P0 实现成十进制 offset）。
    async fn query(
        &self,
        tenant_id: &str,
        filter: &FlowQuery,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<Vec<FlowRow>, FlowError>;

    /// 「谁连过 `addr`」：入站看 `dstaddr`、出站看 `srcaddr`，按主机汇总。
    ///
    /// `plane` 必填：两个面在同一个公网对端上会有逐字相同的窗口，不加平面会把同一批
    /// 字节算两遍（两族不得相加）。
    async fn peers(
        &self,
        tenant_id: &str,
        plane: FlowPlane,
        addr: &str,
        since: DateTime<Utc>,
        until: DateTime<Utc>,
        limit: usize,
    ) -> Result<Vec<FlowPeerRow>, FlowError>;

    /// 服务端聚合：按 `(host_id, peer_addr, protocol, peer_port)` 汇总边 + 时间桶。
    ///
    /// `plane` 必填（单面），不做跨面合并。
    async fn aggregate(
        &self,
        tenant_id: &str,
        query: &FlowAggregateQuery,
    ) -> Result<FlowAggregatePage, FlowError>;
}

/// 未知 `record_schema` 不得进存储：接口层已经挡过（[`FlowRecordIn::validate`]），
/// 到这里说明校验漏了一步 —— 按后端错处理比静默当 `internet` 存下去诚实。
fn reject_unknown_schemas(records: &[FlowRecordIn]) -> Result<(), FlowError> {
    match records.iter().find(|record| record.plane().is_none()) {
        Some(record) => Err(FlowError::Backend(format!(
            "unsupported record_schema {:?} reached the store",
            record.record_schema
        ))),
        None => Ok(()),
    }
}

/// 同上：内网关注会话只认 `wist.internal_flow/v1`。
fn reject_unknown_internal_schemas(records: &[InternalFlowRecordIn]) -> Result<(), FlowError> {
    match records
        .iter()
        .find(|record| record.record_schema != RECORD_SCHEMA_INTERNAL_V1)
    {
        Some(record) => Err(FlowError::Backend(format!(
            "unsupported internal flow record_schema {:?} reached the store",
            record.record_schema
        ))),
        None => Ok(()),
    }
}

/// 内网关注会话的来源字段筛选：`None` 不过滤；缺失归 `unknown`。
fn internal_origin_matches(value: &str, filter: Option<&str>) -> bool {
    match filter {
        None => true,
        Some(filter) => value == filter,
    }
}

fn internal_peer_port_matches(record: &InternalFlowRecordIn, port: &str) -> bool {
    if record.direction == "out" {
        record.dstport == port
    } else {
        record.srcport == port
    }
}

/// 端口筛选：源或宿任一侧命中。
fn port_matches(record: &FlowRecordIn, port: &str) -> bool {
    record.srcport == port || record.dstport == port
}

/// 对端端口：出站看 `dstport`、入站看 `srcport`（与聚合边的分组口径一致）。
fn peer_port_matches(record: &FlowRecordIn, port: &str) -> bool {
    if record.direction == "out" {
        record.dstport == port
    } else {
        record.srcport == port
    }
}

fn timestamp_or_epoch(seconds: i64) -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(seconds, 0)
        .unwrap_or_else(|| DateTime::<Utc>::from_timestamp(0, 0).expect("epoch"))
}

/// 窗口起点所在 UTC 日（分区粒度）。与分区 DDL 的 `day` 同口径。
fn utc_day(timestamp: i64) -> NaiveDate {
    timestamp_or_epoch(timestamp).date_naive()
}

/// 从分区表名解析 UTC 日期：`<parent>_pYYYYMMDD`。
///
/// 只认「父表名 + `_p` + 8 位数字」的严格形状：清理作业直接拼 `DROP TABLE`，
/// 不能让任何非分区表被误删。
fn partition_day_for_name(parent: &str, relname: &str) -> Option<NaiveDate> {
    let suffix = relname.strip_prefix(parent)?.strip_prefix("_p")?;
    if suffix.len() != 8 || !suffix.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    NaiveDate::parse_from_str(suffix, "%Y%m%d").ok()
}

/// 三张按天分区的流表；只允许这三张父表的分区被保留作业删除。
const FLOW_PARTITIONED_TABLES: [&str; 3] =
    ["flow_window", "flow_nic_window", "internal_flow_session"];

fn static_partition_parent(parent: &str) -> Option<&'static str> {
    FLOW_PARTITIONED_TABLES
        .into_iter()
        .find(|table| *table == parent)
}

/// 来源字段筛选：`None` 不过滤；缺失（v1 历史行）归 `unknown`。
fn origin_matches(value: Option<&str>, filter: Option<&str>) -> bool {
    match filter {
        None => true,
        Some(filter) => value.unwrap_or(ORIGIN_UNKNOWN) == filter,
    }
}

/// 一条边在内存里的累加器（只测试用）。
#[derive(Default)]
struct EdgeAccum {
    host_id: String,
    host_name: Option<String>,
    peer_addr: String,
    protocol: String,
    peer_port: String,
    bytes_in: i64,
    bytes_out: i64,
    packets_in: i64,
    packets_out: i64,
    windows_in: i64,
    windows_out: i64,
    first_seen: i64,
    last_seen: i64,
    saw_local: bool,
    saw_remote: bool,
}

impl EdgeAccum {
    /// 与 PG 的 `bool_or` 表达式同口径：只出现同一侧才给出该侧，冲突/无证据归 `unknown`。
    fn initiator(&self) -> &'static str {
        match (self.saw_local, self.saw_remote) {
            (true, false) => "local",
            (false, true) => "remote",
            _ => ORIGIN_UNKNOWN,
        }
    }
}

/// 一个时间桶在内存里的累加器。
#[derive(Default)]
struct BucketAccum {
    bytes_in: i64,
    bytes_out: i64,
    packets_in: i64,
    packets_out: i64,
    windows: i64,
    peers: BTreeSet<String>,
}

// ── 内存实现（测试 / 未编 pg 的部署） ─────────────────────────────────────────

/// 内存实现：按业务键去重/覆盖，并把行留着供查询合约测试用。
///
/// 它存在的意义是让契约测试（幂等、上限、校验、查询）在没有 PG 时也能跑；
/// 它**不是**一个可用的存储后端（重启即失，`/healthz` 会照实报 `memory`）。
#[derive(Debug, Default)]
pub struct MemoryFlowStore {
    rows: Mutex<BTreeMap<String, FlowRecordIn>>,
    internal_rows: Mutex<BTreeMap<String, InternalFlowRecordIn>>,
}

impl MemoryFlowStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn key(tenant_id: &str, record: &FlowRecordIn) -> String {
        // 平面进幂等键：同一五元组、同一窗口在两个面上是**两行**（不得相加）。
        format!(
            "{tenant_id}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            record.plane().map_or("internet", FlowPlane::as_str),
            record.collector_instance_id,
            record.ifname,
            record.direction,
            record.protocol,
            record.srcaddr,
            record.srcport,
            record.dstaddr,
            record.dstport,
            record.icmp_type.as_deref().unwrap_or(""),
            record.icmp_code.as_deref().unwrap_or(""),
            record.start
        )
    }

    fn internal_key(tenant_id: &str, record: &InternalFlowRecordIn) -> String {
        // 会话幂等键：同一会话重发是覆盖；`first_seen` 进键，避免五元组复用把新旧会话合并。
        format!(
            "{tenant_id}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            record.collector_instance_id,
            record.ifname,
            record.rule_id,
            record.direction,
            record.protocol,
            record.srcaddr,
            record.srcport,
            record.dstaddr,
            record.dstport,
            record.icmp_type.as_deref().unwrap_or(""),
            record.icmp_code.as_deref().unwrap_or(""),
            record.first_seen
        )
    }
}

#[async_trait]
impl FlowStore for MemoryFlowStore {
    fn kind(&self) -> &'static str {
        "memory"
    }

    async fn insert_batch(
        &self,
        tenant_id: &str,
        records: &[FlowRecordIn],
    ) -> Result<FlowWriteOutcome, FlowError> {
        reject_unknown_schemas(records)?;
        let mut rows = self.rows.lock().expect("flow store poisoned");
        let mut accepted = 0;
        for record in records {
            let key = Self::key(tenant_id, record);
            if rows.insert(key, record.clone()).is_none() {
                accepted += 1;
            }
        }
        Ok(FlowWriteOutcome {
            accepted,
            partitions: 0,
        })
    }

    async fn insert_internal_batch(
        &self,
        tenant_id: &str,
        records: &[InternalFlowRecordIn],
    ) -> Result<FlowWriteOutcome, FlowError> {
        reject_unknown_internal_schemas(records)?;
        if records.is_empty() {
            return Ok(FlowWriteOutcome::default());
        }
        let mut rows = self
            .internal_rows
            .lock()
            .expect("internal flow store poisoned");
        let mut accepted = 0;
        for record in records {
            let key = Self::internal_key(tenant_id, record);
            if rows.insert(key, record.clone()).is_none() {
                accepted += 1;
            }
        }
        Ok(FlowWriteOutcome {
            accepted,
            partitions: 0,
        })
    }

    async fn purge_expired_partitions(
        &self,
        cutoff_day: NaiveDate,
    ) -> Result<Vec<String>, FlowError> {
        self.rows
            .lock()
            .expect("flow store poisoned")
            .retain(|_, record| utc_day(record.start) > cutoff_day);
        self.internal_rows
            .lock()
            .expect("internal flow store poisoned")
            .retain(|_, record| utc_day(record.first_seen) > cutoff_day);
        Ok(Vec::new())
    }

    async fn stats(&self, tenant_id: &str) -> Result<FlowStoreStats, FlowError> {
        // 内存后端没有 `ingested_at`，用记录里最新的窗口开始时间当「最后一次」：
        // 它只用于测试 / 未编 pg 的部署，语义上够回答「有没有在进来」。
        let prefix = format!("{tenant_id}|");
        let rows = self.rows.lock().expect("flow store poisoned");
        let mut total = 0u64;
        let mut last_start: Option<i64> = None;
        for (key, record) in rows.iter() {
            if !key.starts_with(&prefix) {
                continue;
            }
            total += 1;
            last_start = Some(last_start.map_or(record.start, |at| at.max(record.start)));
        }
        drop(rows);
        let internal = self
            .internal_rows
            .lock()
            .expect("internal flow store poisoned");
        for (key, record) in internal.iter() {
            if !key.starts_with(&prefix) {
                continue;
            }
            total += 1;
            last_start = Some(last_start.map_or(record.first_seen, |at| at.max(record.first_seen)));
        }
        Ok(FlowStoreStats {
            total,
            last_at_ms: last_start.map(|seconds| seconds * 1000),
        })
    }

    async fn query_internal(
        &self,
        tenant_id: &str,
        filter: &InternalFlowQuery,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<Vec<InternalFlowRow>, FlowError> {
        let offset: usize = cursor.and_then(|raw| raw.parse().ok()).unwrap_or(0);
        let prefix = format!("{tenant_id}|");
        let rows = self
            .internal_rows
            .lock()
            .expect("internal flow store poisoned");
        let mut matched: Vec<&InternalFlowRecordIn> = rows
            .iter()
            .filter(|(key, _)| key.starts_with(&prefix))
            .map(|(_, record)| record)
            .filter(|record| {
                record.last_seen >= filter.since.timestamp()
                    && record.first_seen < filter.until.timestamp()
            })
            .filter(|record| {
                filter
                    .host_id
                    .as_deref()
                    .is_none_or(|host| record.host_id == host)
            })
            .filter(|record| {
                filter
                    .rule_id
                    .as_deref()
                    .is_none_or(|rule| record.rule_id == rule)
            })
            .filter(|record| {
                filter
                    .direction
                    .as_deref()
                    .is_none_or(|direction| record.direction == direction)
            })
            .filter(|record| {
                filter
                    .protocol
                    .as_deref()
                    .is_none_or(|protocol| record.protocol == protocol)
            })
            .filter(|record| {
                filter
                    .peer
                    .as_deref()
                    .is_none_or(|peer| record.srcaddr == peer || record.dstaddr == peer)
            })
            .filter(|record| {
                filter
                    .port
                    .as_deref()
                    .is_none_or(|port| record.srcport == port || record.dstport == port)
            })
            .filter(|record| {
                filter
                    .peer_port
                    .as_deref()
                    .is_none_or(|port| internal_peer_port_matches(record, port))
            })
            .filter(|record| {
                !filter
                    .exclude
                    .iter()
                    .any(|addr| record.srcaddr == *addr || record.dstaddr == *addr)
            })
            .filter(|record| {
                internal_origin_matches(&record.traffic_role, filter.traffic_role.as_deref())
            })
            .filter(|record| {
                internal_origin_matches(&record.instigated_by, filter.instigated_by.as_deref())
            })
            .filter(|record| {
                internal_origin_matches(
                    &record.initiated_direction,
                    filter.initiated_direction.as_deref(),
                )
            })
            .collect();
        matched.sort_by(|left, right| {
            right
                .first_seen
                .cmp(&left.first_seen)
                .then_with(|| left.host_id.cmp(&right.host_id))
                .then_with(|| left.direction.cmp(&right.direction))
                .then_with(|| left.protocol.cmp(&right.protocol))
                .then_with(|| left.srcaddr.cmp(&right.srcaddr))
                .then_with(|| left.srcport.cmp(&right.srcport))
                .then_with(|| left.dstaddr.cmp(&right.dstaddr))
                .then_with(|| left.dstport.cmp(&right.dstport))
        });
        Ok(matched
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|record| record.to_row())
            .collect())
    }

    async fn query(
        &self,
        tenant_id: &str,
        filter: &FlowQuery,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<Vec<FlowRow>, FlowError> {
        let offset: usize = cursor.and_then(|raw| raw.parse().ok()).unwrap_or(0);
        let prefix = format!("{tenant_id}|");
        let rows = self.rows.lock().expect("flow store poisoned");
        let mut matched: Vec<&FlowRecordIn> = rows
            .iter()
            .filter(|(key, _)| key.starts_with(&prefix))
            .map(|(_, record)| record)
            .filter(|record| record.start >= filter.since.timestamp())
            .filter(|record| record.start < filter.until.timestamp())
            .filter(|record| {
                filter
                    .host_id
                    .as_deref()
                    .is_none_or(|host| record.host_id == host)
            })
            .filter(|record| {
                filter
                    .direction
                    .as_deref()
                    .is_none_or(|direction| record.direction == direction)
            })
            .filter(|record| {
                filter
                    .protocol
                    .as_deref()
                    .is_none_or(|protocol| record.protocol == protocol)
            })
            .filter(|record| {
                filter
                    .peer
                    .as_deref()
                    .is_none_or(|peer| record.srcaddr == peer || record.dstaddr == peer)
            })
            .filter(|record| {
                filter
                    .port
                    .as_deref()
                    .is_none_or(|port| port_matches(record, port))
            })
            .filter(|record| {
                filter
                    .peer_port
                    .as_deref()
                    .is_none_or(|port| peer_port_matches(record, port))
            })
            .filter(|record| {
                !filter
                    .exclude
                    .iter()
                    .any(|addr| record.srcaddr == *addr || record.dstaddr == *addr)
            })
            .filter(|record| {
                filter
                    .plane
                    .is_none_or(|plane| record.plane() == Some(plane))
            })
            .filter(|record| {
                origin_matches(
                    record.traffic_role.as_deref(),
                    filter.traffic_role.as_deref(),
                )
            })
            .filter(|record| {
                origin_matches(
                    record.instigated_by.as_deref(),
                    filter.instigated_by.as_deref(),
                )
            })
            .filter(|record| {
                origin_matches(
                    record.initiated_direction.as_deref(),
                    filter.initiated_direction.as_deref(),
                )
            })
            .filter(|record| filter.bytes_gt.is_none_or(|minimum| record.bytes > minimum))
            .collect();
        matched.sort_by(|left, right| {
            right
                .start
                .cmp(&left.start)
                .then_with(|| left.host_id.cmp(&right.host_id))
                .then_with(|| left.direction.cmp(&right.direction))
                .then_with(|| left.protocol.cmp(&right.protocol))
                .then_with(|| left.srcaddr.cmp(&right.srcaddr))
                .then_with(|| left.srcport.cmp(&right.srcport))
                .then_with(|| left.dstaddr.cmp(&right.dstaddr))
                .then_with(|| left.dstport.cmp(&right.dstport))
        });
        Ok(matched
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|record| record.to_row())
            .collect())
    }

    async fn peers(
        &self,
        tenant_id: &str,
        plane: FlowPlane,
        addr: &str,
        since: DateTime<Utc>,
        until: DateTime<Utc>,
        limit: usize,
    ) -> Result<Vec<FlowPeerRow>, FlowError> {
        let prefix = format!("{tenant_id}|");
        let rows = self.rows.lock().expect("flow store poisoned");
        let mut by_host: BTreeMap<String, FlowPeerRow> = BTreeMap::new();
        for record in rows
            .iter()
            .filter(|(key, _)| key.starts_with(&prefix))
            .map(|(_, record)| record)
        {
            // 同一对端在两个面上都有记录时逐字相同：不按平面分离就会算两遍。
            if record.plane() != Some(plane) {
                continue;
            }
            if record.start < since.timestamp() || record.start >= until.timestamp() {
                continue;
            }
            let inbound = record.srcaddr == addr;
            let outbound = record.dstaddr == addr;
            if !inbound && !outbound {
                continue;
            }
            let row = by_host
                .entry(record.host_id.clone())
                .or_insert_with(|| FlowPeerRow {
                    host_id: record.host_id.clone(),
                    host_name: record.host_name.clone(),
                    flows_in: 0,
                    bytes_in: 0,
                    flows_out: 0,
                    bytes_out: 0,
                });
            // 与 PG 的 `max(host_name)` 同口径：取字典序最大的非空值
            // （`Option` 的 `Ord` 里 `None < Some(_)`，正好等价）。
            row.host_name = std::cmp::max(row.host_name.take(), record.host_name.clone());
            if inbound {
                row.flows_in += 1;
                row.bytes_in += record.bytes as i64;
            }
            if outbound {
                row.flows_out += 1;
                row.bytes_out += record.bytes as i64;
            }
        }
        let mut rows: Vec<FlowPeerRow> = by_host.into_values().collect();
        rows.sort_by(|left, right| {
            (right.bytes_in + right.bytes_out)
                .cmp(&(left.bytes_in + left.bytes_out))
                .then_with(|| left.host_id.cmp(&right.host_id))
        });
        rows.truncate(limit);
        Ok(rows)
    }

    async fn aggregate(
        &self,
        tenant_id: &str,
        query: &FlowAggregateQuery,
    ) -> Result<FlowAggregatePage, FlowError> {
        let prefix = format!("{tenant_id}|");
        let rows = self.rows.lock().expect("flow store poisoned");
        let bucket_seconds = if query.bucket_seconds <= 0 {
            60
        } else {
            query.bucket_seconds
        };
        let mut edges: BTreeMap<(String, String, String, String), EdgeAccum> = BTreeMap::new();
        let mut buckets: BTreeMap<i64, BucketAccum> = BTreeMap::new();
        let mut coverage = FlowCoverage {
            truncated_windows: 0,
            partial_windows: 0,
        };
        for record in rows
            .iter()
            .filter(|(key, _)| key.starts_with(&prefix))
            .map(|(_, record)| record)
        {
            if record.plane() != Some(query.plane) {
                continue;
            }
            if record.start < query.since.timestamp() || record.start >= query.until.timestamp() {
                continue;
            }
            if query
                .host_id
                .as_deref()
                .is_some_and(|host| record.host_id != host)
            {
                continue;
            }
            if query
                .direction
                .as_deref()
                .is_some_and(|direction| record.direction != direction)
            {
                continue;
            }
            if query
                .protocol
                .as_deref()
                .is_some_and(|protocol| record.protocol != protocol)
            {
                continue;
            }
            if query
                .peer
                .as_deref()
                .is_some_and(|peer| record.srcaddr != peer && record.dstaddr != peer)
            {
                continue;
            }
            if query
                .exclude
                .iter()
                .any(|addr| record.srcaddr == *addr || record.dstaddr == *addr)
            {
                continue;
            }
            if query
                .port
                .as_deref()
                .is_some_and(|port| !port_matches(record, port))
            {
                continue;
            }
            if query
                .peer_port
                .as_deref()
                .is_some_and(|port| !peer_port_matches(record, port))
            {
                continue;
            }
            if !origin_matches(
                record.traffic_role.as_deref(),
                query.traffic_role.as_deref(),
            ) || !origin_matches(
                record.instigated_by.as_deref(),
                query.instigated_by.as_deref(),
            ) || !origin_matches(
                record.initiated_direction.as_deref(),
                query.initiated_direction.as_deref(),
            ) {
                continue;
            }

            if record.truncated {
                coverage.truncated_windows += 1;
            }
            if record.partial.unwrap_or(false) {
                coverage.partial_windows += 1;
            }

            let (peer_addr, peer_port) = if record.direction == "out" {
                (record.dstaddr.clone(), record.dstport.clone())
            } else {
                (record.srcaddr.clone(), record.srcport.clone())
            };
            let key = (
                record.host_id.clone(),
                peer_addr.clone(),
                record.protocol.clone(),
                peer_port.clone(),
            );
            let edge = edges.entry(key).or_insert_with(|| EdgeAccum {
                host_id: record.host_id.clone(),
                host_name: None,
                peer_addr: peer_addr.clone(),
                protocol: record.protocol.clone(),
                peer_port: peer_port.clone(),
                first_seen: record.start,
                last_seen: record.start,
                ..EdgeAccum::default()
            });
            // 与 PG 的 `max(host_name)` 同口径。
            edge.host_name = std::cmp::max(edge.host_name.take(), record.host_name.clone());
            edge.first_seen = edge.first_seen.min(record.start);
            edge.last_seen = edge.last_seen.max(record.start);
            match record.instigated_by.as_deref().unwrap_or(ORIGIN_UNKNOWN) {
                "local" => edge.saw_local = true,
                "remote" => edge.saw_remote = true,
                _ => {}
            }
            // 与 `FlowRecordIn::to_row` 同一条饱和纪律：极端 u64 不能回绕成负数。
            let bytes = i64::try_from(record.bytes).unwrap_or(i64::MAX);
            let packets = i64::try_from(record.packets).unwrap_or(i64::MAX);
            if record.direction == "out" {
                edge.bytes_out = edge.bytes_out.saturating_add(bytes);
                edge.packets_out = edge.packets_out.saturating_add(packets);
                edge.windows_out += 1;
            } else {
                edge.bytes_in = edge.bytes_in.saturating_add(bytes);
                edge.packets_in = edge.packets_in.saturating_add(packets);
                edge.windows_in += 1;
            }

            let bucket_start = record.start.div_euclid(bucket_seconds) * bucket_seconds;
            let bucket = buckets.entry(bucket_start).or_default();
            bucket.windows += 1;
            bucket.peers.insert(peer_addr);
            if record.direction == "out" {
                bucket.bytes_out = bucket.bytes_out.saturating_add(bytes);
                bucket.packets_out = bucket.packets_out.saturating_add(packets);
            } else {
                bucket.bytes_in = bucket.bytes_in.saturating_add(bytes);
                bucket.packets_in = bucket.packets_in.saturating_add(packets);
            }
        }

        let threshold = i64::try_from(query.min_bytes).unwrap_or(i64::MAX);
        let mut edge_rows: Vec<FlowEdgeRow> = edges
            .into_values()
            .map(|edge| {
                let initiator = edge.initiator().to_string();
                FlowEdgeRow {
                    host_id: edge.host_id,
                    host_name: edge.host_name,
                    peer_addr: edge.peer_addr,
                    protocol: edge.protocol,
                    peer_port: edge.peer_port,
                    bytes_in: edge.bytes_in,
                    bytes_out: edge.bytes_out,
                    packets_in: edge.packets_in,
                    packets_out: edge.packets_out,
                    windows_in: edge.windows_in,
                    windows_out: edge.windows_out,
                    first_seen: timestamp_or_epoch(edge.first_seen),
                    last_seen: timestamp_or_epoch(edge.last_seen),
                    initiator,
                }
            })
            .collect();
        let total_bytes = |edge: &FlowEdgeRow| edge.bytes_in.saturating_add(edge.bytes_out);
        edge_rows.sort_by(|left, right| {
            total_bytes(right)
                .cmp(&total_bytes(left))
                .then_with(|| left.host_id.cmp(&right.host_id))
                .then_with(|| left.peer_addr.cmp(&right.peer_addr))
                .then_with(|| left.protocol.cmp(&right.protocol))
                .then_with(|| left.peer_port.cmp(&right.peer_port))
        });
        let total_edges = edge_rows.len() as i64;
        let hidden_edges = edge_rows
            .iter()
            .filter(|edge| total_bytes(edge) < threshold)
            .count() as i64;
        edge_rows.retain(|edge| total_bytes(edge) >= threshold);
        let truncated = edge_rows.len() > query.limit;
        edge_rows.truncate(query.limit);

        let bucket_rows: Vec<FlowBucketRow> = buckets
            .into_iter()
            .map(|(start, bucket)| FlowBucketRow {
                start: timestamp_or_epoch(start),
                bytes_in: bucket.bytes_in,
                bytes_out: bucket.bytes_out,
                packets_in: bucket.packets_in,
                packets_out: bucket.packets_out,
                windows: bucket.windows,
                peers: bucket.peers.len() as i64,
            })
            .collect();

        Ok(FlowAggregatePage {
            plane: query.plane.as_str().to_string(),
            total_edges,
            hidden_edges,
            truncated,
            edges: edge_rows,
            buckets: bucket_rows,
            coverage,
        })
    }
}

#[cfg(feature = "pg")]
pub use pg::PgFlowStore;

#[cfg(feature = "pg")]
mod pg {
    //! PostgreSQL 实现。与索引层共用**同一个连接池**（同一个客户库）：
    //! 分区表的写入是高频小事务，另开一个池只会多占 `max_connections`。

    use async_trait::async_trait;
    use chrono::{DateTime, NaiveDate, Utc};
    use sqlx::postgres::PgPoolOptions;
    use sqlx::types::Json;
    use sqlx::{PgPool, QueryBuilder};

    use crate::domain::flow::{
        FlowAggregatePage, FlowAggregateQuery, FlowBucketRow, FlowCoverage, FlowEdgeRow,
        FlowPeerRow, FlowPlane, FlowQuery, FlowRecordIn, FlowRow,
    };
    use crate::domain::internal_flow::{InternalFlowQuery, InternalFlowRecordIn, InternalFlowRow};

    use super::{
        FlowError, FlowStore, FlowStoreStats, FlowWriteOutcome, partition_day_for_name,
        reject_unknown_internal_schemas, reject_unknown_schemas, static_partition_parent, utc_day,
    };

    #[derive(Debug)]
    pub struct PgFlowStore {
        pool: PgPool,
        /// 已经确认存在的分区（表名 + UTC 日期）——两张表各建各的分区。
        known_partitions: std::sync::Mutex<std::collections::HashSet<(&'static str, NaiveDate)>>,
    }

    /// 平面 → 表名。只映射到两张固定的表，没有任何外部输入参与拼接。
    fn table_for(plane: FlowPlane) -> &'static str {
        match plane {
            FlowPlane::Internet => "flow_window",
            FlowPlane::Full => "flow_nic_window",
        }
    }

    /// 查询语句：两张表同构，只有表名与 `plane` 字面量不同。
    ///
    /// `plane = None` 用 `union all` 把两张表拼起来（列里带字面量 `plane` 供读侧区分）。
    /// 插值全部来自 [`table_for`] 与 `FlowPlane::as_str`（枚举常量）。
    fn flow_query_sql(plane: Option<FlowPlane>) -> String {
        const COLUMNS: &str = "host_id, host_name, ifname, direction, protocol, srcaddr, srcport, \
             dstaddr, dstport, icmp_type, icmp_code, window_start, window_seconds, packets, bytes, \
             truncated, partial, partial_reason, traffic_role, instigated_by, initiated_direction, \
             tcp_flags";
        const FILTERS: &str = "where tenant_id = $1 \
             and window_start >= $2 and window_start < $3 \
             and ($4::text is null or host_id = $4) \
             and ($5::text is null or direction = $5) \
             and ($6::text is null or protocol = $6) \
             and ($7::text is null or srcaddr = $7 or dstaddr = $7) \
             and not (srcaddr = any($10::text[]) or dstaddr = any($10::text[])) \
             and ($11::bigint is null or bytes > $11) \
             and ($12::text is null or srcport = $12 or dstport = $12) \
             and ($13::text is null or (direction = 'out' and dstport = $13) \
                  or (direction = 'in' and srcport = $13)) \
             and ($14::text is null or traffic_role = $14) \
             and ($15::text is null or instigated_by = $15) \
             and ($16::text is null or initiated_direction = $16)";
        const ORDER: &str = "order by window_start desc, host_id, direction, protocol, \
             srcaddr, srcport, dstaddr, dstport limit $8 offset $9";
        match plane {
            Some(plane) => format!(
                "select '{}' as plane, {COLUMNS} from {} {FILTERS} {ORDER}",
                plane.as_str(),
                table_for(plane)
            ),
            None => format!(
                "select * from (select 'internet' as plane, {COLUMNS} from flow_window {FILTERS} \
                 union all \
                 select 'full' as plane, {COLUMNS} from flow_nic_window {FILTERS}\
                 ) t {ORDER}"
            ),
        }
    }

    /// 内网关注会话表（独立表，不参与 `flow_window` / `flow_nic_window` 的平面叠加）。
    const INTERNAL_FLOW_TABLE: &str = "internal_flow_session";

    /// 内网关注会话的查询 SQL（静态语句；所有筛选走可空绑定参数）。
    fn internal_flow_query_sql() -> &'static str {
        "select host_id, host_name, ifname, rule_id, direction, protocol, srcaddr, srcport, \
                dstaddr, dstport, icmp_type, icmp_code, traffic_role, instigated_by, \
                initiated_direction, tcp_flags, first_seen, last_seen, packets, bytes, truncated, \
                dropped, partial, partial_reason \
         from internal_flow_session \
         where tenant_id = $1 \
           and last_seen >= $2 and first_seen < $3 \
           and ($4::text is null or host_id = $4) \
           and ($5::text is null or rule_id = $5) \
           and ($6::text is null or direction = $6) \
           and ($7::text is null or protocol = $7) \
           and ($8::text is null or srcaddr = $8 or dstaddr = $8) \
           and not (srcaddr = any($9::text[]) or dstaddr = any($9::text[])) \
           and ($10::text is null or srcport = $10 or dstport = $10) \
           and ($11::text is null or (direction = 'out' and dstport = $11) \
                or (direction = 'in' and srcport = $11)) \
           and ($12::text is null or traffic_role = $12) \
           and ($13::text is null or instigated_by = $13) \
           and ($14::text is null or initiated_direction = $14) \
         order by first_seen desc, host_id, direction, protocol, srcaddr, srcport, dstaddr, dstport \
         limit $15 offset $16"
    }

    #[derive(Debug, sqlx::FromRow)]
    struct InternalFlowRowDb {
        host_id: String,
        host_name: Option<String>,
        ifname: String,
        rule_id: String,
        direction: String,
        protocol: String,
        srcaddr: String,
        srcport: String,
        dstaddr: String,
        dstport: String,
        icmp_type: String,
        icmp_code: String,
        traffic_role: String,
        instigated_by: String,
        initiated_direction: String,
        tcp_flags: Option<String>,
        first_seen: DateTime<Utc>,
        last_seen: DateTime<Utc>,
        packets: i64,
        bytes: i64,
        truncated: bool,
        dropped: i32,
        partial: bool,
        partial_reason: Option<String>,
    }

    impl From<InternalFlowRowDb> for InternalFlowRow {
        fn from(row: InternalFlowRowDb) -> Self {
            Self {
                host_id: row.host_id,
                host_name: row.host_name,
                ifname: row.ifname,
                rule_id: row.rule_id,
                direction: row.direction,
                protocol: row.protocol,
                srcaddr: row.srcaddr,
                srcport: row.srcport,
                dstaddr: row.dstaddr,
                dstport: row.dstport,
                icmp_type: non_empty(row.icmp_type),
                icmp_code: non_empty(row.icmp_code),
                traffic_role: row.traffic_role,
                instigated_by: row.instigated_by,
                initiated_direction: row.initiated_direction,
                tcp_flags: row.tcp_flags,
                first_seen: row.first_seen,
                last_seen: row.last_seen,
                packets: row.packets,
                bytes: row.bytes,
                truncated: row.truncated,
                dropped: row.dropped,
                partial: row.partial,
                partial_reason: row.partial_reason,
            }
        }
    }

    impl PgFlowStore {
        pub async fn connect(database_url: &str) -> Result<Self, FlowError> {
            let pool = PgPoolOptions::new()
                .max_connections(8)
                .connect(database_url)
                .await
                .map_err(|err| FlowError::Backend(format!("connect postgres: {err}")))?;
            Ok(Self::from_pool(pool))
        }

        /// 复用索引层的池（同一客户库）。`PgPool` 是 `Arc` 内部结构，克隆很便宜。
        pub fn from_pool(pool: PgPool) -> Self {
            Self {
                pool,
                known_partitions: std::sync::Mutex::new(std::collections::HashSet::new()),
            }
        }

        /// 窗口起点所在的 UTC 日期（分区粒度）。
        fn partition_day(timestamp: i64) -> NaiveDate {
            utc_day(timestamp)
        }

        /// 确保某张表某天的分区存在。并发撞 `42P07`（duplicate_table）视为成功。
        async fn ensure_partition(
            &self,
            table: &'static str,
            day: NaiveDate,
        ) -> Result<bool, FlowError> {
            {
                let known = self
                    .known_partitions
                    .lock()
                    .expect("partition set poisoned");
                if known.contains(&(table, day)) {
                    return Ok(false);
                }
            }

            let next = day.succ_opt().ok_or_else(|| {
                FlowError::Backend(format!("partition day {day} has no successor"))
            })?;
            // 名字里的表名来自 [`table_for`]，日期来自 `NaiveDate`（`%Y-%m-%d`），
            // 都不可能带引号或分号。
            let name = format!("{table}_p{}", day.format("%Y%m%d"));
            let ddl = format!(
                "create table if not exists {name} partition of {table} \
                 for values from ('{day} 00:00:00+00') to ('{next} 00:00:00+00')"
            );

            // 动态 SQL 必须显式走 `raw_sql`：sqlx 把 `query()` 限定为静态串（编译期审计注入面）。
            // 这里的全部插值都来自 `NaiveDate::format`（`%Y-%m-%d` 与 `%Y%m%d`），
            // 不可能带引号或分号，也不需要绑定参数（PG 不允许 DDL 用占位符）。
            match sqlx::raw_sql(sqlx::AssertSqlSafe(ddl))
                .execute(&self.pool)
                .await
            {
                Ok(_) => {}
                Err(err) => {
                    // 并发建同一天的分区：另一个请求赢了，这不是错误。
                    let duplicate = err
                        .as_database_error()
                        .and_then(|db_err| db_err.code())
                        .is_some_and(|code| code.as_ref() == "42P07");
                    if !duplicate {
                        return Err(FlowError::Backend(format!("create partition: {err}")));
                    }
                    log::debug!("flow partition {name} already created concurrently");
                }
            }

            self.known_partitions
                .lock()
                .expect("partition set poisoned")
                .insert((table, day));
            Ok(true)
        }
    }

    #[derive(Debug, sqlx::FromRow)]
    struct FlowRowDb {
        plane: String,
        host_id: String,
        host_name: Option<String>,
        ifname: String,
        direction: String,
        protocol: String,
        srcaddr: String,
        srcport: String,
        dstaddr: String,
        dstport: String,
        /// `icmp_type` / `icmp_code` 是 `not null default ''`：空串 = 不适用。
        icmp_type: String,
        icmp_code: String,
        window_start: DateTime<Utc>,
        window_seconds: i32,
        packets: i64,
        bytes: i64,
        truncated: bool,
        partial: bool,
        partial_reason: Option<String>,
        traffic_role: String,
        instigated_by: String,
        initiated_direction: String,
        tcp_flags: Option<String>,
    }

    fn non_empty(value: String) -> Option<String> {
        (!value.is_empty()).then_some(value)
    }

    impl From<FlowRowDb> for FlowRow {
        fn from(row: FlowRowDb) -> Self {
            Self {
                plane: row.plane,
                host_id: row.host_id,
                host_name: row.host_name,
                ifname: row.ifname,
                direction: row.direction,
                protocol: row.protocol,
                srcaddr: row.srcaddr,
                srcport: row.srcport,
                dstaddr: row.dstaddr,
                dstport: row.dstport,
                icmp_type: non_empty(row.icmp_type),
                icmp_code: non_empty(row.icmp_code),
                window_start: row.window_start,
                window_seconds: row.window_seconds,
                packets: row.packets,
                bytes: row.bytes,
                truncated: row.truncated,
                partial: row.partial,
                partial_reason: row.partial_reason,
                traffic_role: row.traffic_role,
                instigated_by: row.instigated_by,
                initiated_direction: row.initiated_direction,
                tcp_flags: row.tcp_flags,
            }
        }
    }

    #[derive(Debug, sqlx::FromRow)]
    struct FlowPeerRowDb {
        host_id: String,
        host_name: Option<String>,
        flows_in: i64,
        bytes_in: i64,
        flows_out: i64,
        bytes_out: i64,
    }

    #[derive(Debug, sqlx::FromRow)]
    struct FlowEdgeRowDb {
        host_id: String,
        host_name: Option<String>,
        peer_addr: String,
        protocol: String,
        peer_port: String,
        bytes_in: i64,
        bytes_out: i64,
        packets_in: i64,
        packets_out: i64,
        windows_in: i64,
        windows_out: i64,
        first_seen: DateTime<Utc>,
        last_seen: DateTime<Utc>,
        initiator: String,
    }

    #[derive(Debug, sqlx::FromRow)]
    struct FlowBucketRowDb {
        bucket_start: DateTime<Utc>,
        bytes_in: i64,
        bytes_out: i64,
        packets_in: i64,
        packets_out: i64,
        windows: i64,
        peers: i64,
    }

    #[derive(Debug, sqlx::FromRow)]
    struct FlowAggregateSummaryDb {
        total_edges: i64,
        hidden_edges: i64,
    }

    #[derive(Debug, sqlx::FromRow)]
    struct FlowCoverageDb {
        truncated_windows: i64,
        partial_windows: i64,
    }

    /// 聚合查询的公共筛选子句（占位符 $1..$13，两张表同构）。
    const AGGREGATE_FILTERS: &str = "where tenant_id = $1 \
         and window_start >= $2 and window_start < $3 \
         and ($4::text is null or host_id = $4) \
         and ($5::text is null or direction = $5) \
         and ($6::text is null or protocol = $6) \
         and ($7::text is null or srcaddr = $7 or dstaddr = $7) \
         and not (srcaddr = any($8::text[]) or dstaddr = any($8::text[])) \
         and ($9::text is null or srcport = $9 or dstport = $9) \
         and ($10::text is null or (direction = 'out' and dstport = $10) \
              or (direction = 'in' and srcport = $10)) \
         and ($11::text is null or traffic_role = $11) \
         and ($12::text is null or instigated_by = $12) \
         and ($13::text is null or initiated_direction = $13)";

    impl From<FlowPeerRowDb> for FlowPeerRow {
        fn from(row: FlowPeerRowDb) -> Self {
            Self {
                host_id: row.host_id,
                host_name: row.host_name,
                flows_in: row.flows_in,
                bytes_in: row.bytes_in,
                flows_out: row.flows_out,
                bytes_out: row.bytes_out,
            }
        }
    }

    #[async_trait]
    impl FlowStore for PgFlowStore {
        fn kind(&self) -> &'static str {
            "postgres"
        }

        /// 时间倒序查询。可选筛选全部用 `$n is null or …` 的静态语句盖住
        /// （sqlx 0.9 不接受拼出来的 SQL），分页用 offset —— 与索引层同一个口径。
        ///
        /// 两个面各一张表（`flow_window` / `flow_nic_window`）：`plane` 未指定时用
        /// `union all` 拼起来，列里补一个字面量 `plane` 供读侧区分。
        async fn query(
            &self,
            tenant_id: &str,
            filter: &FlowQuery,
            limit: usize,
            cursor: Option<&str>,
        ) -> Result<Vec<FlowRow>, FlowError> {
            let offset: i64 = cursor
                .and_then(|raw| raw.parse().ok())
                .unwrap_or(0_i64)
                .max(0);
            let rows =
                sqlx::query_as::<_, FlowRowDb>(sqlx::AssertSqlSafe(flow_query_sql(filter.plane)))
                    .bind(tenant_id)
                    .bind(filter.since)
                    .bind(filter.until)
                    .bind(filter.host_id.as_deref())
                    .bind(filter.direction.as_deref())
                    .bind(filter.protocol.as_deref())
                    .bind(filter.peer.as_deref())
                    .bind(limit as i64)
                    .bind(offset)
                    .bind(filter.exclude.clone())
                    .bind(
                        filter
                            .bytes_gt
                            .map(|value| i64::try_from(value).unwrap_or(i64::MAX)),
                    )
                    .bind(filter.port.as_deref())
                    .bind(filter.peer_port.as_deref())
                    .bind(filter.traffic_role.as_deref())
                    .bind(filter.instigated_by.as_deref())
                    .bind(filter.initiated_direction.as_deref())
                    .fetch_all(&self.pool)
                    .await
                    .map_err(|err| FlowError::Backend(format!("query flow windows: {err}")))?;
            Ok(rows.into_iter().map(FlowRow::from).collect())
        }

        /// 「谁连过 `addr`」：入站看 `dstaddr`、出站看 `srcaddr`，按主机各算一遍。
        ///
        /// 平面由**表**表达（不跨表聚合）：两个面在同一个对端上会有逐字相同的窗口。
        async fn peers(
            &self,
            tenant_id: &str,
            plane: FlowPlane,
            addr: &str,
            since: DateTime<Utc>,
            until: DateTime<Utc>,
            limit: usize,
        ) -> Result<Vec<FlowPeerRow>, FlowError> {
            let sql = format!(
                "select host_id, \
                        max(host_name) as host_name, \
                        count(*) filter (where srcaddr = $4) as flows_in, \
                        coalesce(sum(bytes) filter (where srcaddr = $4), 0)::bigint as bytes_in, \
                        count(*) filter (where dstaddr = $4) as flows_out, \
                        coalesce(sum(bytes) filter (where dstaddr = $4), 0)::bigint as bytes_out \
                 from {} \
                 where tenant_id = $1 \
                   and window_start >= $2 and window_start < $3 \
                   and (srcaddr = $4 or dstaddr = $4) \
                 group by host_id \
                 order by (coalesce(sum(bytes) filter (where srcaddr = $4), 0) \
                           + coalesce(sum(bytes) filter (where dstaddr = $4), 0)) desc, \
                          host_id \
                 limit $5",
                table_for(plane)
            );
            let rows = sqlx::query_as::<_, FlowPeerRowDb>(sqlx::AssertSqlSafe(sql))
                .bind(tenant_id)
                .bind(since)
                .bind(until)
                .bind(addr)
                .bind(limit as i64)
                .fetch_all(&self.pool)
                .await
                .map_err(|err| FlowError::Backend(format!("query flow peers: {err}")))?;
            Ok(rows.into_iter().map(FlowPeerRow::from).collect())
        }

        /// 服务端聚合：单面单表，不跨 `flow_window` / `flow_nic_window`。
        ///
        /// 三条查询：分组汇总（总数 / 隐藏数）、Top-N 边、时间桶，外加一条覆盖标记。
        /// 全部复用 `AGGREGATE_FILTERS`，与列表/对端反查同一口径。
        async fn aggregate(
            &self,
            tenant_id: &str,
            query: &FlowAggregateQuery,
        ) -> Result<FlowAggregatePage, FlowError> {
            let table = table_for(query.plane);
            let grouped = format!(
                "select host_id, max(host_name) as host_name, peer_addr, protocol, peer_port, \
                        coalesce(sum(bytes) filter (where direction = 'in'), 0)::bigint as bytes_in, \
                        coalesce(sum(bytes) filter (where direction = 'out'), 0)::bigint as bytes_out, \
                        coalesce(sum(packets) filter (where direction = 'in'), 0)::bigint as packets_in, \
                        coalesce(sum(packets) filter (where direction = 'out'), 0)::bigint as packets_out, \
                        count(*) filter (where direction = 'in') as windows_in, \
                        count(*) filter (where direction = 'out') as windows_out, \
                        min(window_start) as first_seen, max(window_start) as last_seen, \
                        case \
                          when bool_or(instigated_by = 'local') \
                           and bool_or(instigated_by = 'remote') then 'unknown' \
                          when bool_or(instigated_by = 'local') then 'local' \
                          when bool_or(instigated_by = 'remote') then 'remote' \
                          else 'unknown' \
                        end as initiator \
                 from ( \
                   select host_id, host_name, protocol, direction, bytes, packets, window_start, \
                          instigated_by, \
                          case when direction = 'out' then dstaddr else srcaddr end as peer_addr, \
                          case when direction = 'out' then dstport else srcport end as peer_port \
                   from {table} {AGGREGATE_FILTERS} \
                 ) flow \
                 group by host_id, peer_addr, protocol, peer_port"
            );
            let min_bytes = i64::try_from(query.min_bytes).unwrap_or(i64::MAX);

            let summary_sql = format!(
                "select count(*) as total_edges, \
                        count(*) filter (where (bytes_in + bytes_out) < $14) as hidden_edges \
                 from ({grouped}) g"
            );
            let summary =
                sqlx::query_as::<_, FlowAggregateSummaryDb>(sqlx::AssertSqlSafe(summary_sql))
                    .bind(tenant_id)
                    .bind(query.since)
                    .bind(query.until)
                    .bind(query.host_id.as_deref())
                    .bind(query.direction.as_deref())
                    .bind(query.protocol.as_deref())
                    .bind(query.peer.as_deref())
                    .bind(query.exclude.clone())
                    .bind(query.port.as_deref())
                    .bind(query.peer_port.as_deref())
                    .bind(query.traffic_role.as_deref())
                    .bind(query.instigated_by.as_deref())
                    .bind(query.initiated_direction.as_deref())
                    .bind(min_bytes)
                    .fetch_one(&self.pool)
                    .await
                    .map_err(|err| FlowError::Backend(format!("aggregate flow edges: {err}")))?;

            let edges_sql = format!(
                "select * from ({grouped}) g \
                 where (bytes_in + bytes_out) >= $14 \
                 order by (bytes_in + bytes_out) desc, host_id, peer_addr, protocol, peer_port \
                 limit $15"
            );
            let edges = sqlx::query_as::<_, FlowEdgeRowDb>(sqlx::AssertSqlSafe(edges_sql))
                .bind(tenant_id)
                .bind(query.since)
                .bind(query.until)
                .bind(query.host_id.as_deref())
                .bind(query.direction.as_deref())
                .bind(query.protocol.as_deref())
                .bind(query.peer.as_deref())
                .bind(query.exclude.clone())
                .bind(query.port.as_deref())
                .bind(query.peer_port.as_deref())
                .bind(query.traffic_role.as_deref())
                .bind(query.instigated_by.as_deref())
                .bind(query.initiated_direction.as_deref())
                .bind(min_bytes)
                .bind(query.limit as i64)
                .fetch_all(&self.pool)
                .await
                .map_err(|err| FlowError::Backend(format!("aggregate flow edges: {err}")))?;

            let buckets_sql = format!(
                "select to_timestamp( \
                            ((extract(epoch from window_start)::bigint / $14::bigint) * $14::bigint)::double precision \
                        ) as bucket_start, \
                        coalesce(sum(bytes) filter (where direction = 'in'), 0)::bigint as bytes_in, \
                        coalesce(sum(bytes) filter (where direction = 'out'), 0)::bigint as bytes_out, \
                        coalesce(sum(packets) filter (where direction = 'in'), 0)::bigint as packets_in, \
                        coalesce(sum(packets) filter (where direction = 'out'), 0)::bigint as packets_out, \
                        count(*) as windows, \
                        count(distinct case when direction = 'out' then dstaddr else srcaddr end) as peers \
                 from {table} {AGGREGATE_FILTERS} \
                 group by 1 order by 1"
            );
            let buckets = sqlx::query_as::<_, FlowBucketRowDb>(sqlx::AssertSqlSafe(buckets_sql))
                .bind(tenant_id)
                .bind(query.since)
                .bind(query.until)
                .bind(query.host_id.as_deref())
                .bind(query.direction.as_deref())
                .bind(query.protocol.as_deref())
                .bind(query.peer.as_deref())
                .bind(query.exclude.clone())
                .bind(query.port.as_deref())
                .bind(query.peer_port.as_deref())
                .bind(query.traffic_role.as_deref())
                .bind(query.instigated_by.as_deref())
                .bind(query.initiated_direction.as_deref())
                .bind(query.bucket_seconds.max(1))
                .fetch_all(&self.pool)
                .await
                .map_err(|err| FlowError::Backend(format!("aggregate flow buckets: {err}")))?;

            let coverage_sql = format!(
                "select count(*) filter (where truncated) as truncated_windows, \
                        count(*) filter (where partial) as partial_windows \
                 from {table} {AGGREGATE_FILTERS}"
            );
            let coverage = sqlx::query_as::<_, FlowCoverageDb>(sqlx::AssertSqlSafe(coverage_sql))
                .bind(tenant_id)
                .bind(query.since)
                .bind(query.until)
                .bind(query.host_id.as_deref())
                .bind(query.direction.as_deref())
                .bind(query.protocol.as_deref())
                .bind(query.peer.as_deref())
                .bind(query.exclude.clone())
                .bind(query.port.as_deref())
                .bind(query.peer_port.as_deref())
                .bind(query.traffic_role.as_deref())
                .bind(query.instigated_by.as_deref())
                .bind(query.initiated_direction.as_deref())
                .fetch_one(&self.pool)
                .await
                .map_err(|err| FlowError::Backend(format!("aggregate flow coverage: {err}")))?;

            let total_edges = summary.total_edges;
            let hidden_edges = summary.hidden_edges;
            let visible = total_edges - hidden_edges;
            let truncated = visible > edges.len() as i64;
            Ok(FlowAggregatePage {
                plane: query.plane.as_str().to_string(),
                total_edges,
                hidden_edges,
                truncated,
                edges: edges
                    .into_iter()
                    .map(|row| FlowEdgeRow {
                        host_id: row.host_id,
                        host_name: row.host_name,
                        peer_addr: row.peer_addr,
                        protocol: row.protocol,
                        peer_port: row.peer_port,
                        bytes_in: row.bytes_in,
                        bytes_out: row.bytes_out,
                        packets_in: row.packets_in,
                        packets_out: row.packets_out,
                        windows_in: row.windows_in,
                        windows_out: row.windows_out,
                        first_seen: row.first_seen,
                        last_seen: row.last_seen,
                        initiator: row.initiator,
                    })
                    .collect(),
                buckets: buckets
                    .into_iter()
                    .map(|row| FlowBucketRow {
                        start: row.bucket_start,
                        bytes_in: row.bytes_in,
                        bytes_out: row.bytes_out,
                        packets_in: row.packets_in,
                        packets_out: row.packets_out,
                        windows: row.windows,
                        peers: row.peers,
                    })
                    .collect(),
                coverage: FlowCoverage {
                    truncated_windows: coverage.truncated_windows,
                    partial_windows: coverage.partial_windows,
                },
            })
        }

        async fn insert_batch(
            &self,
            tenant_id: &str,
            records: &[FlowRecordIn],
        ) -> Result<FlowWriteOutcome, FlowError> {
            reject_unknown_schemas(records)?;
            let mut partitions = 0;
            // 按平面分流到各自的表 —— 表名只来自枚举（`table_for`），没有外部输入。
            for plane in FlowPlane::ALL {
                let batch: Vec<&FlowRecordIn> = records
                    .iter()
                    .filter(|record| record.plane() == Some(plane))
                    .collect();
                if batch.is_empty() {
                    continue;
                }
                let table = table_for(plane);

                let mut days: Vec<NaiveDate> = batch
                    .iter()
                    .map(|record| Self::partition_day(record.start))
                    .collect();
                days.sort_unstable();
                days.dedup();
                for day in days {
                    if self.ensure_partition(table, day).await? {
                        partitions += 1;
                    }
                }

                let mut builder: QueryBuilder<sqlx::Postgres> = QueryBuilder::new(format!(
                    "insert into {table} (\
                     tenant_id, collector_instance_id, ifname, direction, protocol, \
                     srcaddr, srcport, dstaddr, dstport, icmp_type, icmp_code, \
                     window_start, window_seconds, host_id, host_name, ifindex, if_mac, \
                     local_addrs, kernel, packets, bytes, wire_bytes, skb_count, gso_skb_count, \
                     truncated, dropped, partial, partial_reason, coverage, source, capture, \
                     traffic_role, instigated_by, initiated_direction, tcp_flags) "
                ));

                builder.push_values(batch.iter(), |mut row, record| {
                    let window_start = DateTime::<Utc>::from_timestamp(record.start, 0)
                        .unwrap_or_else(|| DateTime::<Utc>::from_timestamp(0, 0).expect("epoch"));
                    let (traffic_role, instigated_by, initiated_direction, tcp_flags) =
                        record.origin_values();
                    row.push_bind(tenant_id)
                        .push_bind(&record.collector_instance_id)
                        .push_bind(&record.ifname)
                        .push_bind(&record.direction)
                        .push_bind(&record.protocol)
                        .push_bind(&record.srcaddr)
                        .push_bind(&record.srcport)
                        .push_bind(&record.dstaddr)
                        .push_bind(&record.dstport)
                        .push_bind(record.icmp_type.as_deref().unwrap_or(""))
                        .push_bind(record.icmp_code.as_deref().unwrap_or(""))
                        .push_bind(window_start)
                        .push_bind(i32::try_from(record.window_seconds).unwrap_or(60))
                        .push_bind(&record.host_id)
                        .push_bind(record.host_name.as_deref())
                        .push_bind(record.ifindex)
                        .push_bind(record.if_mac.as_deref())
                        .push_bind(Json(&record.local_addrs))
                        .push_bind(record.kernel.as_deref())
                        .push_bind(i64::try_from(record.packets).unwrap_or(i64::MAX))
                        .push_bind(i64::try_from(record.bytes).unwrap_or(i64::MAX))
                        .push_bind(
                            record
                                .wire_bytes
                                .map(|value| i64::try_from(value).unwrap_or(i64::MAX)),
                        )
                        .push_bind(
                            record
                                .skb_count
                                .map(|value| i64::try_from(value).unwrap_or(i64::MAX)),
                        )
                        .push_bind(
                            record
                                .gso_skb_count
                                .map(|value| i64::try_from(value).unwrap_or(i64::MAX)),
                        )
                        .push_bind(record.truncated)
                        .push_bind(i32::try_from(record.dropped).unwrap_or(i32::MAX))
                        .push_bind(record.partial.unwrap_or(false))
                        .push_bind(record.partial_reason.as_deref())
                        .push_bind(&record.coverage)
                        .push_bind(&record.source)
                        .push_bind(&record.capture)
                        .push_bind(traffic_role)
                        .push_bind(instigated_by)
                        .push_bind(initiated_direction)
                        .push_bind(tcp_flags);
                });

                builder.push(
                    " on conflict (tenant_id, collector_instance_id, ifname, direction, protocol, \
                     srcaddr, srcport, dstaddr, dstport, icmp_type, icmp_code, window_start) \
                     do update set \
                     window_seconds = excluded.window_seconds, \
                     host_id = excluded.host_id, \
                     host_name = excluded.host_name, \
                     ifindex = excluded.ifindex, \
                     if_mac = excluded.if_mac, \
                     local_addrs = excluded.local_addrs, \
                     kernel = excluded.kernel, \
                     packets = excluded.packets, \
                     bytes = excluded.bytes, \
                     wire_bytes = excluded.wire_bytes, \
                     skb_count = excluded.skb_count, \
                     gso_skb_count = excluded.gso_skb_count, \
                     truncated = excluded.truncated, \
                     dropped = excluded.dropped, \
                     partial = excluded.partial, \
                     partial_reason = excluded.partial_reason, \
                     coverage = excluded.coverage, \
                     source = excluded.source, \
                     capture = excluded.capture, \
                     traffic_role = excluded.traffic_role, \
                     instigated_by = excluded.instigated_by, \
                     initiated_direction = excluded.initiated_direction, \
                     tcp_flags = excluded.tcp_flags, \
                     ingested_at = now()",
                );

                builder
                    .build()
                    .execute(&self.pool)
                    .await
                    .map_err(|err| FlowError::Backend(format!("upsert {table}: {err}")))?;
            }

            let accepted = i64::try_from(records.len()).unwrap_or(i64::MAX);
            if accepted > 0 {
                sqlx::query(
                    "insert into flow_ingest_state (tenant_id, total, last_at) \
                     values ($1, $2, now()) \
                     on conflict (tenant_id) do update set \
                       total = flow_ingest_state.total + excluded.total, \
                       last_at = greatest(flow_ingest_state.last_at, excluded.last_at)",
                )
                .bind(tenant_id)
                .bind(accepted)
                .execute(&self.pool)
                .await
                .map_err(|err| FlowError::Backend(format!("update flow ingest state: {err}")))?;
            }

            Ok(FlowWriteOutcome {
                accepted: records.len(),
                partitions,
            })
        }

        /// 内网关注会话查询（独立表，按时间窗重叠）。
        async fn query_internal(
            &self,
            tenant_id: &str,
            filter: &InternalFlowQuery,
            limit: usize,
            cursor: Option<&str>,
        ) -> Result<Vec<InternalFlowRow>, FlowError> {
            let offset: i64 = cursor
                .and_then(|raw| raw.parse().ok())
                .unwrap_or(0_i64)
                .max(0);
            let rows = sqlx::query_as::<_, InternalFlowRowDb>(internal_flow_query_sql())
                .bind(tenant_id)
                .bind(filter.since)
                .bind(filter.until)
                .bind(filter.host_id.as_deref())
                .bind(filter.rule_id.as_deref())
                .bind(filter.direction.as_deref())
                .bind(filter.protocol.as_deref())
                .bind(filter.peer.as_deref())
                .bind(filter.exclude.clone())
                .bind(filter.port.as_deref())
                .bind(filter.peer_port.as_deref())
                .bind(filter.traffic_role.as_deref())
                .bind(filter.instigated_by.as_deref())
                .bind(filter.initiated_direction.as_deref())
                .bind(limit as i64)
                .bind(offset)
                .fetch_all(&self.pool)
                .await
                .map_err(|err| {
                    FlowError::Backend(format!("query internal flow sessions: {err}"))
                })?;
            Ok(rows.into_iter().map(InternalFlowRow::from).collect())
        }

        async fn insert_internal_batch(
            &self,
            tenant_id: &str,
            records: &[InternalFlowRecordIn],
        ) -> Result<FlowWriteOutcome, FlowError> {
            reject_unknown_internal_schemas(records)?;
            if records.is_empty() {
                return Ok(FlowWriteOutcome::default());
            }
            let mut partitions = 0;
            let mut days: Vec<NaiveDate> = records
                .iter()
                .map(|record| Self::partition_day(record.first_seen))
                .collect();
            days.sort_unstable();
            days.dedup();
            for day in days {
                if self.ensure_partition(INTERNAL_FLOW_TABLE, day).await? {
                    partitions += 1;
                }
            }

            let mut builder: QueryBuilder<sqlx::Postgres> = QueryBuilder::new(format!(
                "insert into {INTERNAL_FLOW_TABLE} (\
                 tenant_id, collector_instance_id, ifname, ifindex, if_mac, \
                 host_id, host_name, kernel, local_addrs, source, coverage, capture, \
                 rule_id, direction, protocol, srcaddr, srcport, dstaddr, dstport, \
                 icmp_type, icmp_code, traffic_role, instigated_by, initiated_direction, tcp_flags, \
                 first_seen, last_seen, packets, bytes, wire_bytes, wire_bytes_source, \
                 skb_count, gso_skb_count, truncated, dropped, partial, partial_reason) "
            ));
            builder.push_values(records.iter(), |mut row, record| {
                let first_seen = DateTime::<Utc>::from_timestamp(record.first_seen, 0)
                    .unwrap_or_else(|| DateTime::<Utc>::from_timestamp(0, 0).expect("epoch"));
                let last_seen = DateTime::<Utc>::from_timestamp(record.last_seen, 0)
                    .unwrap_or_else(|| DateTime::<Utc>::from_timestamp(0, 0).expect("epoch"));
                row.push_bind(tenant_id)
                    .push_bind(&record.collector_instance_id)
                    .push_bind(&record.ifname)
                    .push_bind(record.ifindex)
                    .push_bind(record.if_mac.as_deref())
                    .push_bind(&record.host_id)
                    .push_bind(record.host_name.as_deref())
                    .push_bind(record.kernel.as_deref())
                    .push_bind(Json(&record.local_addrs))
                    .push_bind(&record.source)
                    .push_bind(&record.coverage)
                    .push_bind(&record.capture)
                    .push_bind(&record.rule_id)
                    .push_bind(&record.direction)
                    .push_bind(&record.protocol)
                    .push_bind(&record.srcaddr)
                    .push_bind(&record.srcport)
                    .push_bind(&record.dstaddr)
                    .push_bind(&record.dstport)
                    .push_bind(record.icmp_type.as_deref().unwrap_or(""))
                    .push_bind(record.icmp_code.as_deref().unwrap_or(""))
                    .push_bind(&record.traffic_role)
                    .push_bind(&record.instigated_by)
                    .push_bind(&record.initiated_direction)
                    .push_bind(record.tcp_flags.as_deref())
                    .push_bind(first_seen)
                    .push_bind(last_seen)
                    .push_bind(i64::try_from(record.packets).unwrap_or(i64::MAX))
                    .push_bind(i64::try_from(record.bytes).unwrap_or(i64::MAX))
                    .push_bind(
                        record
                            .wire_bytes
                            .map(|value| i64::try_from(value).unwrap_or(i64::MAX)),
                    )
                    .push_bind(&record.wire_bytes_source)
                    .push_bind(
                        record
                            .skb_count
                            .map(|value| i64::try_from(value).unwrap_or(i64::MAX)),
                    )
                    .push_bind(
                        record
                            .gso_skb_count
                            .map(|value| i64::try_from(value).unwrap_or(i64::MAX)),
                    )
                    .push_bind(record.truncated)
                    .push_bind(i32::try_from(record.dropped).unwrap_or(i32::MAX))
                    .push_bind(record.partial.unwrap_or(false))
                    .push_bind(record.partial_reason.as_deref());
            });
            builder.push(
                " on conflict (tenant_id, collector_instance_id, ifname, rule_id, direction, \
                 protocol, srcaddr, srcport, dstaddr, dstport, icmp_type, icmp_code, first_seen) \
                 do update set \
                 ifindex = excluded.ifindex, \
                 if_mac = excluded.if_mac, \
                 host_id = excluded.host_id, \
                 host_name = excluded.host_name, \
                 kernel = excluded.kernel, \
                 local_addrs = excluded.local_addrs, \
                 source = excluded.source, \
                 coverage = excluded.coverage, \
                 capture = excluded.capture, \
                 traffic_role = excluded.traffic_role, \
                 instigated_by = excluded.instigated_by, \
                 initiated_direction = excluded.initiated_direction, \
                 tcp_flags = excluded.tcp_flags, \
                 last_seen = excluded.last_seen, \
                 packets = excluded.packets, \
                 bytes = excluded.bytes, \
                 wire_bytes = excluded.wire_bytes, \
                 wire_bytes_source = excluded.wire_bytes_source, \
                 skb_count = excluded.skb_count, \
                 gso_skb_count = excluded.gso_skb_count, \
                 truncated = excluded.truncated, \
                 dropped = excluded.dropped, \
                 partial = excluded.partial, \
                 partial_reason = excluded.partial_reason, \
                 ingested_at = now()",
            );
            builder.build().execute(&self.pool).await.map_err(|err| {
                FlowError::Backend(format!("upsert {INTERNAL_FLOW_TABLE}: {err}"))
            })?;

            let accepted = i64::try_from(records.len()).unwrap_or(i64::MAX);
            if accepted > 0 {
                sqlx::query(
                    "insert into flow_ingest_state (tenant_id, total, last_at) \
                     values ($1, $2, now()) \
                     on conflict (tenant_id) do update set \
                       total = flow_ingest_state.total + excluded.total, \
                       last_at = greatest(flow_ingest_state.last_at, excluded.last_at)",
                )
                .bind(tenant_id)
                .bind(accepted)
                .execute(&self.pool)
                .await
                .map_err(|err| FlowError::Backend(format!("update flow ingest state: {err}")))?;
            }

            Ok(FlowWriteOutcome {
                accepted: records.len(),
                partitions,
            })
        }

        async fn purge_expired_partitions(
            &self,
            cutoff_day: NaiveDate,
        ) -> Result<Vec<String>, FlowError> {
            let rows: Vec<(String, String)> = sqlx::query_as(
                "select c.relname, p.relname \
                 from pg_inherits i \
                 join pg_class c on c.oid = i.inhrelid \
                 join pg_class p on p.oid = i.inhparent \
                 where p.oid in ( \
                   to_regclass('flow_window')::oid, \
                   to_regclass('flow_nic_window')::oid, \
                   to_regclass('internal_flow_session')::oid \
                 ) \
                 order by c.relname",
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|err| FlowError::Backend(format!("list flow partitions: {err}")))?;

            let mut expired: Vec<(String, &'static str, NaiveDate)> = Vec::new();
            for (relname, parent) in rows {
                let Some(table) = static_partition_parent(&parent) else {
                    continue;
                };
                let Some(day) = partition_day_for_name(table, &relname) else {
                    log::warn!("flow_retention_skipped_unrecognized_partition relname={relname}");
                    continue;
                };
                if day <= cutoff_day {
                    expired.push((relname, table, day));
                }
            }
            expired.sort_by(|left, right| left.2.cmp(&right.2).then_with(|| left.0.cmp(&right.0)));

            let mut dropped = Vec::with_capacity(expired.len());
            let mut errors = Vec::new();
            for (relname, table, day) in expired {
                // `relname` 已由 partition_day_for_name 校验为「已知父表 + _p + 8 位数字」，
                // 不含引号或分号；仍用双引号包起来，避免大小写 / 保留字意外。
                let ddl = format!("drop table if exists \"{relname}\"");
                match sqlx::raw_sql(sqlx::AssertSqlSafe(ddl))
                    .execute(&self.pool)
                    .await
                {
                    Ok(_) => {
                        self.known_partitions
                            .lock()
                            .expect("partition set poisoned")
                            .remove(&(table, day));
                        log::info!(
                            "flow_retention_dropped_partition table={relname} day={}",
                            day.format("%Y-%m-%d")
                        );
                        dropped.push(relname);
                    }
                    Err(err) => {
                        log::warn!("flow_retention_drop_failed table={relname}: {err}");
                        errors.push(format!("{relname}: {err}"));
                    }
                }
            }
            if errors.is_empty() {
                Ok(dropped)
            } else {
                Err(FlowError::Backend(format!(
                    "drop expired flow partitions failed: {}",
                    errors.join("; ")
                )))
            }
        }

        async fn stats(&self, tenant_id: &str) -> Result<FlowStoreStats, FlowError> {
            // 计数在写入路径累加并落在小表里，这里只按主键取一行（O(1)）。
            let row: Option<(i64, Option<DateTime<Utc>>)> =
                sqlx::query_as("select total, last_at from flow_ingest_state where tenant_id = $1")
                    .bind(tenant_id)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|err| FlowError::Backend(format!("stats flow ingest state: {err}")))?;
            let (total, last_at) = row.unwrap_or((0, None));
            Ok(FlowStoreStats {
                total: total.max(0) as u64,
                last_at_ms: last_at.map(|at| at.timestamp_millis()),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::flow::RECORD_SCHEMA_V1;

    fn record(start: i64, dst_port: &str) -> FlowRecordIn {
        FlowRecordIn {
            record_schema: RECORD_SCHEMA_V1.to_string(),
            source: "host_ebpf".to_string(),
            coverage: "host_partial".to_string(),
            capture: "tc_egress".to_string(),
            collector_instance_id: "agent-host-1".to_string(),
            host_id: "host-1".to_string(),
            host_name: None,
            kernel: None,
            ifname: "eth0".to_string(),
            ifindex: 2,
            if_mac: None,
            local_addrs: Vec::new(),
            direction: "out".to_string(),
            protocol: "6".to_string(),
            srcaddr: "10.0.0.1".to_string(),
            dstaddr: "1.1.1.1".to_string(),
            srcport: "50000".to_string(),
            dstport: dst_port.to_string(),
            icmp_type: None,
            icmp_code: None,
            start,
            end: start + 60,
            window_seconds: 60,
            packets: 1,
            bytes: 60,
            wire_bytes: None,
            wire_bytes_source: "unavailable".to_string(),
            skb_count: None,
            gso_skb_count: None,
            truncated: false,
            dropped: 0,
            partial: None,
            partial_reason: None,
            traffic_role: None,
            instigated_by: None,
            initiated_direction: None,
            tcp_flags: None,
        }
    }

    #[tokio::test]
    async fn resending_the_same_window_does_not_grow_the_store() {
        let store = MemoryFlowStore::new();
        let batch = [record(1_789_470_120, "443")];

        let first = store.insert_batch("c-001", &batch).await.expect("first");
        assert_eq!(first.accepted, 1);
        let second = store.insert_batch("c-001", &batch).await.expect("second");
        assert_eq!(second.accepted, 0, "同键重发应当被覆盖而不是新增");
    }

    /// 同一个五元组、同一窗口在两个面上是**两行**：幂等键含平面。
    #[tokio::test]
    async fn the_two_planes_are_two_rows_in_memory_too() {
        let store = MemoryFlowStore::new();
        let internet = record(1_789_470_120, "443");
        let mut overlay = internet.clone();
        overlay.record_schema = crate::domain::flow::RECORD_SCHEMA_NIC_V1.to_string();

        assert_eq!(
            store
                .insert_batch("c-001", std::slice::from_ref(&internet))
                .await
                .unwrap()
                .accepted,
            1
        );
        assert_eq!(
            store
                .insert_batch("c-001", &[overlay])
                .await
                .unwrap()
                .accepted,
            1,
            "另一面的同一条记录不能被当成重发"
        );
        assert_eq!(
            store
                .insert_batch("c-001", &[internet])
                .await
                .unwrap()
                .accepted,
            0,
            "同一面重发仍是覆盖"
        );
    }

    /// 未知版本不得进存储：接口层该挡的都挡了，到这里还出现就是校验漏了一步。
    #[tokio::test]
    async fn an_unknown_schema_never_reaches_storage() {
        let store = MemoryFlowStore::new();
        let mut bad = record(1_789_470_120, "443");
        bad.record_schema = "wist.host_flow/v9".to_string();
        assert!(store.insert_batch("c-001", &[bad]).await.is_err());
    }

    /// 租户是幂等键的第一段：两个客户写同一份记录是两条不同的行。
    #[tokio::test]
    async fn the_same_record_under_two_tenants_is_two_rows() {
        let store = MemoryFlowStore::new();
        let batch = [record(1_789_470_120, "443")];
        assert_eq!(
            store.insert_batch("c-001", &batch).await.unwrap().accepted,
            1
        );
        assert_eq!(
            store.insert_batch("c-002", &batch).await.unwrap().accepted,
            1
        );
    }

    #[tokio::test]
    async fn different_ports_are_different_windows() {
        let store = MemoryFlowStore::new();
        let batch = [record(1_789_470_120, "443"), record(1_789_470_120, "80")];
        assert_eq!(
            store.insert_batch("c-001", &batch).await.unwrap().accepted,
            2
        );
    }

    fn internal_record(first_seen: i64) -> InternalFlowRecordIn {
        InternalFlowRecordIn {
            record_schema: RECORD_SCHEMA_INTERNAL_V1.to_string(),
            source: "host_ebpf".to_string(),
            coverage: "host_partial".to_string(),
            capture: "tc_egress".to_string(),
            collector_instance_id: "agent-host-1".to_string(),
            host_id: "host-1".to_string(),
            host_name: None,
            kernel: None,
            ifname: "eth0".to_string(),
            ifindex: 2,
            if_mac: None,
            local_addrs: Vec::new(),
            rule_id: "internal-watch".to_string(),
            traffic_role: "endpoint".to_string(),
            instigated_by: "local".to_string(),
            initiated_direction: "out".to_string(),
            tcp_flags: Some("syn".to_string()),
            direction: "out".to_string(),
            protocol: "6".to_string(),
            srcaddr: "10.0.0.1".to_string(),
            dstaddr: "10.0.0.2".to_string(),
            srcport: "50000".to_string(),
            dstport: "22".to_string(),
            icmp_type: None,
            icmp_code: None,
            first_seen,
            last_seen: first_seen + 60,
            packets: 1,
            bytes: 60,
            wire_bytes: None,
            wire_bytes_source: "unavailable".to_string(),
            skb_count: None,
            gso_skb_count: None,
            truncated: false,
            dropped: 0,
            partial: None,
            partial_reason: None,
        }
    }

    #[tokio::test]
    async fn internal_batches_are_idempotent_and_reject_unknown_schemas() {
        let store = MemoryFlowStore::new();
        let batch = [internal_record(1_789_470_120)];
        assert_eq!(
            store
                .insert_internal_batch("c-001", &batch)
                .await
                .unwrap()
                .accepted,
            1
        );
        let mut updated = batch[0].clone();
        updated.bytes = 9_999;
        // 同键覆盖：不新增行，且查出来的字段是最新的。
        assert_eq!(
            store
                .insert_internal_batch("c-001", &[updated])
                .await
                .unwrap()
                .accepted,
            0
        );
        let filter = InternalFlowQuery {
            host_id: None,
            rule_id: None,
            peer: None,
            direction: None,
            protocol: None,
            port: None,
            peer_port: None,
            exclude: Vec::new(),
            traffic_role: None,
            instigated_by: None,
            initiated_direction: None,
            since: DateTime::<Utc>::from_timestamp(1_789_470_000, 0).unwrap(),
            until: DateTime::<Utc>::from_timestamp(1_789_471_000, 0).unwrap(),
        };
        let rows = store
            .query_internal("c-001", &filter, 10, None)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].bytes, 9_999);

        // 空批是 no-op。
        assert_eq!(
            store.insert_internal_batch("c-001", &[]).await.unwrap(),
            FlowWriteOutcome::default()
        );

        let mut bad = internal_record(1_789_470_180);
        bad.record_schema = "wist.internal_flow/v9".to_string();
        assert!(store.insert_internal_batch("c-001", &[bad]).await.is_err());
    }

    fn utc_ts(year: i32, month: u32, day: u32) -> i64 {
        NaiveDate::from_ymd_opt(year, month, day)
            .expect("valid date")
            .and_hms_opt(12, 0, 0)
            .expect("valid time")
            .and_utc()
            .timestamp()
    }

    #[test]
    fn partition_names_parse_only_strict_dated_partitions() {
        let expected = NaiveDate::from_ymd_opt(2026, 12, 15).expect("date");
        assert_eq!(
            partition_day_for_name("flow_window", "flow_window_p20261215"),
            Some(expected)
        );
        assert_eq!(
            partition_day_for_name("flow_window", "flow_nic_window_p20261215"),
            None,
            "父表不匹配的分区不能解析"
        );
        assert_eq!(
            partition_day_for_name("flow_window", "flow_window_p20261332"),
            None,
            "非法日期必须拒绝"
        );
        assert_eq!(
            partition_day_for_name("flow_window", "flow_window_p2026121"),
            None,
            "日期段必须恰好 8 位"
        );
        assert_eq!(
            partition_day_for_name("flow_window", "flow_window_p20261215x"),
            None,
            "尾部多余字符必须拒绝"
        );
        assert_eq!(partition_day_for_name("flow_window", "flow_window"), None);
    }

    #[tokio::test]
    async fn memory_purge_removes_records_on_or_before_the_cutoff_day() {
        let store = MemoryFlowStore::new();
        let old_day = utc_ts(2026, 12, 15);
        let kept_day = utc_ts(2026, 12, 16);
        store
            .insert_batch("c-001", &[record(old_day, "443"), record(kept_day, "443")])
            .await
            .unwrap();
        store
            .insert_internal_batch("c-001", &[internal_record(old_day)])
            .await
            .unwrap();

        let cutoff = NaiveDate::from_ymd_opt(2026, 12, 15).expect("cutoff");
        assert!(
            store
                .purge_expired_partitions(cutoff)
                .await
                .unwrap()
                .is_empty()
        );
        let stats = store.stats("c-001").await.unwrap();
        assert_eq!(stats.total, 1, "cutoff 当天及更早的记录应被清掉");
    }
}
