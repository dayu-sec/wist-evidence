//! 主机流记录的窗口行（`wist.host_flow/v1` 与 `wist.host_flow/v2`）。
//!
//! 形状的唯一权威在 `wist_contracts::host_flow::HostFlowRecord` / `HostFlowV2Record`（agentd 产出）。
//! 证据服务不依赖那个 crate，也不重建模型：网关已经按契约严格解析并校验过一遍，
//! 到这里只做**落库需要的那部分**——所以这里的结构体：
//!
//! - 只含入库的字段（不落 `port_unavailable` 这种纯标记，它有值时端口已经是 `"0"`）；
//! - `#[serde(default)]` 允许上游加字段而不破这里（加字段 = 升 `record_schema`，
//!   版本闸门在 `validate` 里）；
//! - **重新做不变量检查**：不信任"上游已经查过"，因为这条链路有两个调用方
//!   （网关转发、现场 curl 补投），校验只有一份才算稳。
//!
//! v1 / v2 双读：v2 只新增连接来源字段（`traffic_role` / `instigated_by` /
//! `initiated_direction` 恒出现，`tcp_flags` 可选），其余字段与口径不变。
//! v1 历史记录没有来源字段，读侧一律按 `unknown` 处理（不折叠到任何一侧）。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// v1 记录版本。改字段语义要升它（与契约 crate 同值）。
pub const RECORD_SCHEMA_V1: &str = "wist.host_flow/v1";

/// v2 记录版本：v1 字段 + 连接来源（`traffic_role` / `instigated_by` /
/// `initiated_direction` / 可选 `tcp_flags`）。
pub const RECORD_SCHEMA_V2: &str = "wist.host_flow/v2";

/// 网卡全流量记录版本（`wist.nic_flow/v1`）。
///
/// 与 [`RECORD_SCHEMA_V1`] 是**两个闸门**，但字段集完全相同 —— 契约侧
/// （`wist_contracts::nic_flow`）就是同一个结构体的别名，差别只有口径：
/// 公网面只留「一端是公网」，全流量面不做地址过滤。
pub const RECORD_SCHEMA_NIC_V1: &str = "wist.nic_flow/v1";

/// 网卡全流量记录的 v2 版本（与 [`RECORD_SCHEMA_V2`] 同一套来源字段）。
pub const RECORD_SCHEMA_NIC_V2: &str = "wist.nic_flow/v2";

/// 来源字段闭集与 `wist_contracts::flow_origin` 同值（证据服务不依赖那个 crate）。
pub const TRAFFIC_ROLES: [&str; 3] = ["endpoint", "forwarded", "unknown"];
pub const INSTIGATED_BYS: [&str; 3] = ["local", "remote", "unknown"];
pub const INITIATED_DIRECTIONS: [&str; 3] = ["in", "out", "unknown"];
pub const TCP_FLAGS_EVIDENCE: [&str; 2] = ["syn", "syn+ack"];
/// 来源字段缺失（v1 历史数据 / 未证实）时的读侧归一值。
pub const ORIGIN_UNKNOWN: &str = "unknown";

/// 一条记录属于哪个观测面。**由 `record_schema` 决定**，不看 `ifname`：
/// 同一张网卡可能同时被两个面观测（平台显式指定 + `HostFlow:auto` 选中同一张卡），
/// 采到的 `bytes` / `packets` 逐字段相同，但它们是两行、两族指标，**不得相加**。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowPlane {
    /// 公网面（`wist.host_flow/v1`）：只留「一端是公网」。
    Internet,
    /// 全流量面（`wist.nic_flow/v1`）：不做地址过滤（东西向也算）。
    Full,
}

impl FlowPlane {
    pub const ALL: [FlowPlane; 2] = [Self::Internet, Self::Full];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Internet => "internet",
            Self::Full => "full",
        }
    }

    /// 由记录版本得平面；未知版本返回 `None`（就是 [`FlowRecordIn::validate`] 的那道闸门）。
    ///
    /// v1 / v2 都认：版本只决定字段集，不改变平面口径。
    pub fn from_schema(schema: &str) -> Option<Self> {
        match schema {
            RECORD_SCHEMA_V1 | RECORD_SCHEMA_V2 => Some(Self::Internet),
            RECORD_SCHEMA_NIC_V1 | RECORD_SCHEMA_NIC_V2 => Some(Self::Full),
            _ => None,
        }
    }

    /// 查询参数里的取值：`internet` / `full`。
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|plane| plane.as_str() == value)
    }
}

/// 查询默认返回条数。
pub const DEFAULT_QUERY_LIMIT: usize = 500;
/// 查询最多返回条数（再大就让调用方按时间窗切）。
pub const MAX_QUERY_LIMIT: usize = 5000;
/// 一次查询允许的最长时间范围：31 天（与设计稿 §7 一致）。
pub const MAX_QUERY_RANGE_SECONDS: i64 = 31 * 24 * 3600;

/// 聚合视图默认 / 最多返回的边数（Top-N）。
pub const DEFAULT_AGGREGATE_LIMIT: usize = 200;
pub const MAX_AGGREGATE_LIMIT: usize = 500;
/// 时间桶的最小 / 最大秒数，以及单次响应允许的最大桶数。
pub const MIN_BUCKET_SECONDS: i64 = 60;
pub const MAX_BUCKET_SECONDS: i64 = 86_400;
pub const MAX_BUCKET_COUNT: i64 = 1000;

/// 端口筛选：采集侧把端口存成十进制文本（ICMP 固定 `"0"`）。
///
/// 只认纯 ASCII 数字：`parse::<u16>()` 会接受 `+80`，但那不是合法端口文本，
/// 拿去和库里的 `"80"` 做等值比较也永远不会命中。
pub fn valid_port(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u16>().is_ok()
}

/// 把校验过的端口文本规范成十进制（`"0443"` → `"443"`），与采集侧写法对齐。
pub fn canonical_port(value: &str) -> Option<String> {
    if !valid_port(value) {
        return None;
    }
    value.parse::<u16>().ok().map(|port| port.to_string())
}

/// 一次写入最多接受多少条记录。与 agentd 的单拍上限（4096）一致：
/// 超过这个数说明调用方没按批切，直接拒（**不截断** —— 静默截断是最坏的失败形状）。
pub const MAX_RECORDS_PER_WRITE: usize = 4096;

#[derive(Debug, Clone, Deserialize)]
pub struct FlowRecordIn {
    pub record_schema: String,
    pub source: String,
    pub coverage: String,
    pub capture: String,
    pub collector_instance_id: String,
    pub host_id: String,
    #[serde(default)]
    pub host_name: Option<String>,
    #[serde(default)]
    pub kernel: Option<String>,
    pub ifname: String,
    pub ifindex: i32,
    #[serde(default)]
    pub if_mac: Option<String>,
    #[serde(default)]
    pub local_addrs: Vec<String>,
    pub direction: String,
    pub protocol: String,
    pub srcaddr: String,
    pub dstaddr: String,
    pub srcport: String,
    pub dstport: String,
    #[serde(default)]
    pub icmp_type: Option<String>,
    #[serde(default)]
    pub icmp_code: Option<String>,
    /// Unix 秒（窗口起点，UTC 整分对齐）。
    pub start: i64,
    /// Unix 秒（半开区间：`[start, end)`）。
    pub end: i64,
    pub window_seconds: u32,
    pub packets: u64,
    pub bytes: u64,
    #[serde(default)]
    pub wire_bytes: Option<u64>,
    pub wire_bytes_source: String,
    #[serde(default)]
    pub skb_count: Option<u64>,
    #[serde(default)]
    pub gso_skb_count: Option<u64>,
    pub truncated: bool,
    pub dropped: u32,
    #[serde(default)]
    pub partial: Option<bool>,
    #[serde(default)]
    pub partial_reason: Option<String>,
    // ── v2 连接来源字段（v2 恒出现；v1 缺失，读侧按 `unknown`）──
    #[serde(default)]
    pub traffic_role: Option<String>,
    #[serde(default)]
    pub instigated_by: Option<String>,
    #[serde(default)]
    pub initiated_direction: Option<String>,
    /// 握手证据包的规范标志串（`syn` / `syn+ack`）；无证据或非 TCP 不出现。
    #[serde(default)]
    pub tcp_flags: Option<String>,
}

impl FlowRecordIn {
    /// 落库前的不变量检查。返回的是**稳定的错误码**（进响应体的 `failures[]`，
    /// 现场靠它区分"版本不对"与"字段写错"）。
    pub fn validate(&self) -> Result<(), &'static str> {
        // 两个面各一个闸门：**取值**决定平面，字段集不变。
        if self.plane().is_none() {
            return Err("unsupported_record_schema");
        }
        // 版本闸门：来源字段只属于 v2；v1 带来源字段说明上游改了字段集却没升版本。
        let v2 = self.is_v2_schema();
        if !v2
            && (self.traffic_role.is_some()
                || self.instigated_by.is_some()
                || self.initiated_direction.is_some()
                || self.tcp_flags.is_some())
        {
            return Err("origin_fields_require_v2");
        }
        if self.direction != "in" && self.direction != "out" {
            return Err("invalid_direction");
        }
        if !matches!(self.protocol.as_str(), "1" | "6" | "17" | "58") {
            return Err("invalid_protocol");
        }
        // 窗口是半开区间，长度必须自洽：`end - start == window_seconds`。
        if self.window_seconds == 0
            || self.end.checked_sub(self.start) != Some(i64::from(self.window_seconds))
        {
            return Err("window_length_mismatch");
        }
        if self.ifindex < 0 || self.start < 0 {
            return Err("invalid_numeric_field");
        }
        if self.collector_instance_id.is_empty()
            || self.ifname.is_empty()
            || self.host_id.is_empty()
        {
            return Err("missing_identity");
        }
        if v2 {
            // 与 `HostFlowV2Record::validate` 同口径：三字段恒出现、闭集、
            // 非 endpoint 不得声称 `local`/`remote`。
            let (Some(role), Some(instigated), Some(initiated)) = (
                self.traffic_role.as_deref(),
                self.instigated_by.as_deref(),
                self.initiated_direction.as_deref(),
            ) else {
                return Err("missing_origin_fields");
            };
            if !TRAFFIC_ROLES.contains(&role) {
                return Err("invalid_traffic_role");
            }
            if !INSTIGATED_BYS.contains(&instigated) {
                return Err("invalid_instigated_by");
            }
            if !INITIATED_DIRECTIONS.contains(&initiated) {
                return Err("invalid_initiated_direction");
            }
            if role != "endpoint" && instigated != ORIGIN_UNKNOWN {
                return Err("instigated_by_requires_endpoint_role");
            }
            if let Some(flags) = self.tcp_flags.as_deref()
                && !TCP_FLAGS_EVIDENCE.contains(&flags)
            {
                return Err("invalid_tcp_flags");
            }
        }
        Ok(())
    }

    /// 是否是 v2 记录版本（`wist.host_flow/v2` 或 `wist.nic_flow/v2`）。
    pub fn is_v2_schema(&self) -> bool {
        matches!(
            self.record_schema.as_str(),
            RECORD_SCHEMA_V2 | RECORD_SCHEMA_NIC_V2
        )
    }

    /// 归一后的来源字段（缺失 = `unknown`）+ 证据串，供行转换与落库共用。
    pub(crate) fn origin_values(&self) -> (&str, &str, &str, Option<&str>) {
        (
            self.traffic_role.as_deref().unwrap_or(ORIGIN_UNKNOWN),
            self.instigated_by.as_deref().unwrap_or(ORIGIN_UNKNOWN),
            self.initiated_direction
                .as_deref()
                .unwrap_or(ORIGIN_UNKNOWN),
            self.tcp_flags.as_deref(),
        )
    }

    /// 幂等键在日志/诊断里的可读形式（**不是**入库用的键，入库走唯一约束）。
    pub fn describe(&self) -> String {
        format!(
            "{} {} {}:{}-{}:{} @{}",
            self.ifname,
            self.direction,
            self.srcaddr,
            self.srcport,
            self.dstaddr,
            self.dstport,
            self.start
        )
    }

    /// 这条记录属于哪个观测面（由 `record_schema` 决定；未知版本返回 `None`）。
    pub fn plane(&self) -> Option<FlowPlane> {
        FlowPlane::from_schema(&self.record_schema)
    }

    /// 读侧的一行（形状与写侧一致，只是不带 `end` 之类的派生字段）。
    pub(crate) fn to_row(&self) -> FlowRow {
        let (traffic_role, instigated_by, initiated_direction, tcp_flags) = self.origin_values();
        FlowRow {
            plane: self
                .plane()
                .map_or("internet", FlowPlane::as_str)
                .to_string(),
            host_id: self.host_id.clone(),
            host_name: self.host_name.clone(),
            // 唯一键含 `ifname`：同一五元组在两块网卡上就是两行，读侧必须能解释它们。
            ifname: self.ifname.clone(),
            direction: self.direction.clone(),
            protocol: self.protocol.clone(),
            srcaddr: self.srcaddr.clone(),
            srcport: self.srcport.clone(),
            dstaddr: self.dstaddr.clone(),
            dstport: self.dstport.clone(),
            icmp_type: self.icmp_type.clone(),
            icmp_code: self.icmp_code.clone(),
            window_start: DateTime::<Utc>::from_timestamp(self.start, 0)
                .unwrap_or_else(|| DateTime::<Utc>::from_timestamp(0, 0).expect("epoch")),
            window_seconds: i32::try_from(self.window_seconds).unwrap_or(60),
            // `u64 → i64` 用饱和转换：单窗口不可能到这个量级，但 `as` 溢出会静默变成负数。
            packets: i64::try_from(self.packets).unwrap_or(i64::MAX),
            bytes: i64::try_from(self.bytes).unwrap_or(i64::MAX),
            truncated: self.truncated,
            partial: self.partial.unwrap_or(false),
            partial_reason: self.partial_reason.clone(),
            traffic_role: traffic_role.to_string(),
            instigated_by: instigated_by.to_string(),
            initiated_direction: initiated_direction.to_string(),
            tcp_flags: tcp_flags.map(str::to_string),
        }
    }
}

/// 读侧的筛选条件。时间范围必填（由接口层按默认值/上限夹好）。
#[derive(Debug, Clone)]
pub struct FlowQuery {
    pub host_id: Option<String>,
    /// 对端地址：`srcaddr` 或 `dstaddr` 命中都算（「谁连过它」的前置筛选）。
    pub peer: Option<String>,
    pub direction: Option<String>,
    pub protocol: Option<String>,
    pub since: DateTime<Utc>,
    /// 半开区间上界（`window_start < until`）。
    pub until: DateTime<Utc>,
    /// 排除地址：源或宿命中任一地址的行不返回（空 = 不过滤）。
    pub exclude: Vec<String>,
    /// 字节下限（**严格大于**）：滤掉小流量窗口（`None` = 不过滤）。
    pub bytes_gt: Option<u64>,
    /// 端口：源或宿任一侧命中（`None` = 不过滤）。
    pub port: Option<String>,
    /// 对端端口：出站看 `dstport`、入站看 `srcport`（与聚合边的口径一致）。
    pub peer_port: Option<String>,
    /// 只看某个观测面。`None` = 不过滤（两个平面都返回）——
    /// 接口层的默认值是 `internet`（保持历史口径），显式 `plane=all` 才会拿到 `None`。
    pub plane: Option<FlowPlane>,
    /// 连接来源筛选（v2）：`endpoint` / `forwarded` / `unknown`；v1 历史行归 `unknown`。
    pub traffic_role: Option<String>,
    /// 发起方筛选（v2）：`local` / `remote` / `unknown`；v1 历史行归 `unknown`。
    pub instigated_by: Option<String>,
    /// 发起握手包方向筛选（v2）：`in` / `out` / `unknown`；v1 历史行归 `unknown`。
    pub initiated_direction: Option<String>,
}

/// 查询返回的一行窗口记录。
#[derive(Debug, Clone, Serialize)]
pub struct FlowRow {
    /// `internet` / `full` —— 与指标两族同口径，**不得相加**。
    pub plane: String,
    pub host_id: String,
    pub host_name: Option<String>,
    /// 观测到这条流的网卡（唯一键的一部分：同一五元组在两块网卡上是两行）。
    pub ifname: String,
    pub direction: String,
    pub protocol: String,
    pub srcaddr: String,
    /// ICMP / ICMPv6 没有端口，采集侧固定写 `"0"`（与云侧口径一致）—— 展示端要当
    /// 「没有端口」处理，不能当真的 0 号端口。
    pub srcport: String,
    pub dstaddr: String,
    pub dstport: String,
    /// 仅 ICMP / ICMPv6：type / code（其它协议为 `null`）。
    pub icmp_type: Option<String>,
    pub icmp_code: Option<String>,
    pub window_start: DateTime<Utc>,
    pub window_seconds: i32,
    pub packets: i64,
    pub bytes: i64,
    /// 本窗口发生过聚合表上限淘汰（`packets` / `bytes` 偏低）。
    pub truncated: bool,
    /// 本窗口只覆盖了一部分（进程启动 / 读表竞态）；`partial_reason` 说原因。
    pub partial: bool,
    pub partial_reason: Option<String>,
    /// 连接来源（v2）：`endpoint` / `forwarded` / `unknown`；v1 历史行恒 `unknown`。
    pub traffic_role: String,
    /// 发起方（v2）：`local` / `remote` / `unknown`；v1 历史行恒 `unknown`。
    pub instigated_by: String,
    /// 发起握手包方向（v2）：`in` / `out` / `unknown`；v1 历史行恒 `unknown`。
    pub initiated_direction: String,
    /// 握手证据包的规范标志串（`syn` / `syn+ack`）；无证据为 `null`。
    pub tcp_flags: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowPage {
    pub rows: Vec<FlowRow>,
    pub next_cursor: Option<String>,
}

/// 「谁连过这个地址」的聚合行：出站看 `srcaddr`、入站看 `dstaddr`，按主机汇总。
#[derive(Debug, Clone, Serialize)]
pub struct FlowPeerRow {
    pub host_id: String,
    pub host_name: Option<String>,
    pub flows_in: i64,
    pub bytes_in: i64,
    pub flows_out: i64,
    pub bytes_out: i64,
}

/// 聚合视图的筛选条件：**必须指定单个平面**（两个面不得混算）。
#[derive(Debug, Clone)]
pub struct FlowAggregateQuery {
    pub host_id: Option<String>,
    pub peer: Option<String>,
    pub direction: Option<String>,
    pub protocol: Option<String>,
    /// 端口：源或宿任一侧命中。
    pub port: Option<String>,
    /// 对端端口：出站看 `dstport`、入站看 `srcport`。
    pub peer_port: Option<String>,
    pub since: DateTime<Utc>,
    /// 半开区间上界（`window_start < until`）。
    pub until: DateTime<Utc>,
    pub exclude: Vec<String>,
    pub plane: FlowPlane,
    /// 边总字节（in + out）下限：低于它的边不算进返回列表，只计入 `hidden_edges`。
    /// 阈值只影响「返回哪些边」，不在入库层丢数据。
    pub min_bytes: u64,
    pub limit: usize,
    /// 时间桶宽度（秒）。
    pub bucket_seconds: i64,
    /// 连接来源筛选（v2）：`endpoint` / `forwarded` / `unknown`。
    pub traffic_role: Option<String>,
    /// 发起方筛选（v2）：`local` / `remote` / `unknown`。
    pub instigated_by: Option<String>,
    /// 发起握手包方向筛选（v2）：`in` / `out` / `unknown`。
    pub initiated_direction: Option<String>,
}

/// 图上的一条边：一台主机与一个对端（协议 + 对端端口）的聚合。
///
/// `in` / `out` 是**相对被观测网卡**的方向，不是「谁发起」：v1 无法区分主动外联的回包。
#[derive(Debug, Clone, Serialize)]
pub struct FlowEdgeRow {
    pub host_id: String,
    pub host_name: Option<String>,
    pub peer_addr: String,
    pub protocol: String,
    /// 对端端口（出站看 dstport、入站看 srcport）；ICMP 固定 `"0"`。
    pub peer_port: String,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub packets_in: i64,
    pub packets_out: i64,
    pub windows_in: i64,
    pub windows_out: i64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    /// 边级发起方：聚合自记录 `instigated_by`。
    ///
    /// 只出现同一侧（全 `local` 或全 `remote`）才给出该侧；两侧都出现过（五元组复用 /
    /// 不同连接聚合到同一条边）或全是 `unknown`（含 v1 历史行）时为 `unknown`。
    pub initiator: String,
}

/// 时间线的一个桶。
#[derive(Debug, Clone, Serialize)]
pub struct FlowBucketRow {
    pub start: DateTime<Utc>,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub packets_in: i64,
    pub packets_out: i64,
    pub windows: i64,
    /// 这个桶里出现过的不同对端地址数。
    pub peers: i64,
}

/// 覆盖标记：被截断 / 不完整的窗口数（计数偏低或只覆盖一部分）。
#[derive(Debug, Clone, Serialize)]
pub struct FlowCoverage {
    pub truncated_windows: i64,
    pub partial_windows: i64,
}

/// 聚合视图响应：Top-N 边 + 时间线 + 隐藏/截断说明。
#[derive(Debug, Clone, Serialize)]
pub struct FlowAggregatePage {
    pub plane: String,
    /// 满足筛选的分组总数（阈值与 Top-N 之前）。
    pub total_edges: i64,
    /// 因 `min_bytes` 被隐藏的边数。
    pub hidden_edges: i64,
    /// 达到阈值的边是否超过 `limit`（只返回了前 `limit` 条）。
    pub truncated: bool,
    pub edges: Vec<FlowEdgeRow>,
    pub buckets: Vec<FlowBucketRow>,
    pub coverage: FlowCoverage,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> FlowRecordIn {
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
            local_addrs: vec!["10.118.0.14".to_string()],
            direction: "out".to_string(),
            protocol: "6".to_string(),
            srcaddr: "10.118.0.14".to_string(),
            dstaddr: "88.214.25.121".to_string(),
            srcport: "50123".to_string(),
            dstport: "443".to_string(),
            icmp_type: None,
            icmp_code: None,
            start: 1_789_470_120,
            end: 1_789_470_180,
            window_seconds: 60,
            packets: 13,
            bytes: 1460,
            wire_bytes: None,
            wire_bytes_source: "unavailable".to_string(),
            skb_count: Some(4),
            gso_skb_count: Some(1),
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

    #[test]
    fn a_documented_record_validates() {
        record().validate().expect("valid");
    }

    #[test]
    fn an_unknown_record_schema_is_rejected() {
        // 版本闸门：加字段必须升版本，不能悄悄改 v1 的语义。
        let mut item = record();
        item.record_schema = "wist.host_flow/v9".to_string();
        assert_eq!(item.validate(), Err("unsupported_record_schema"));
    }

    fn v2_record() -> FlowRecordIn {
        let mut item = record();
        item.record_schema = RECORD_SCHEMA_V2.to_string();
        item.traffic_role = Some("endpoint".to_string());
        item.instigated_by = Some("local".to_string());
        item.initiated_direction = Some("out".to_string());
        item.tcp_flags = Some("syn".to_string());
        item
    }

    #[test]
    fn v2_validates_and_maps_to_the_same_planes() {
        let item = v2_record();
        item.validate().expect("v2 valid");
        assert_eq!(item.plane(), Some(FlowPlane::Internet));
        let row = item.to_row();
        assert_eq!(row.traffic_role, "endpoint");
        assert_eq!(row.instigated_by, "local");
        assert_eq!(row.initiated_direction, "out");
        assert_eq!(row.tcp_flags.as_deref(), Some("syn"));

        let mut nic = v2_record();
        nic.record_schema = RECORD_SCHEMA_NIC_V2.to_string();
        assert_eq!(nic.plane(), Some(FlowPlane::Full));
        nic.validate().expect("nic v2 valid");

        // v1 历史行：缺来源字段 → 读侧归 `unknown`。
        let row = record().to_row();
        assert_eq!(row.traffic_role, ORIGIN_UNKNOWN);
        assert_eq!(row.instigated_by, ORIGIN_UNKNOWN);
        assert_eq!(row.initiated_direction, ORIGIN_UNKNOWN);
        assert!(row.tcp_flags.is_none());
    }

    #[test]
    fn v2_requires_origin_fields_and_closed_sets() {
        let mut missing = v2_record();
        missing.instigated_by = None;
        assert_eq!(missing.validate(), Err("missing_origin_fields"));

        let mut role = v2_record();
        role.traffic_role = Some("nat".to_string());
        assert_eq!(role.validate(), Err("invalid_traffic_role"));

        let mut instigated = v2_record();
        instigated.instigated_by = Some("peer".to_string());
        assert_eq!(instigated.validate(), Err("invalid_instigated_by"));

        let mut initiated = v2_record();
        initiated.initiated_direction = Some("both".to_string());
        assert_eq!(initiated.validate(), Err("invalid_initiated_direction"));

        let mut flags = v2_record();
        flags.tcp_flags = Some("syn+ack+psh".to_string());
        assert_eq!(flags.validate(), Err("invalid_tcp_flags"));
    }

    #[test]
    fn non_endpoint_roles_cannot_claim_an_instigator() {
        for role in ["forwarded", "unknown"] {
            let mut item = v2_record();
            item.traffic_role = Some(role.to_string());
            item.instigated_by = Some("local".to_string());
            assert_eq!(
                item.validate(),
                Err("instigated_by_requires_endpoint_role"),
                "{role}"
            );

            item.instigated_by = Some(ORIGIN_UNKNOWN.to_string());
            item.validate().expect("forwarded/unknown must be unknown");
        }
    }

    #[test]
    fn v1_cannot_carry_origin_fields() {
        let mut item = record();
        item.traffic_role = Some("endpoint".to_string());
        assert_eq!(item.validate(), Err("origin_fields_require_v2"));

        let mut item = record();
        item.tcp_flags = Some("syn".to_string());
        assert_eq!(item.validate(), Err("origin_fields_require_v2"));
    }

    /// 两个面是**两个闸门、同一套字段**：`record_schema` 决定平面，字段一个字不改。
    #[test]
    fn the_nic_schema_is_valid_and_maps_to_the_full_plane() {
        let mut item = record();
        assert_eq!(item.plane(), Some(FlowPlane::Internet));
        item.record_schema = RECORD_SCHEMA_NIC_V1.to_string();
        assert_eq!(item.plane(), Some(FlowPlane::Full));
        item.validate().expect("nic schema is valid");
        assert_eq!(item.to_row().plane, "full");

        // 读数侧的名字是稳定字符串（对外形状），改它就要改契约。
        assert_eq!(FlowPlane::Internet.as_str(), "internet");
        assert_eq!(FlowPlane::Full.as_str(), "full");
        assert_eq!(FlowPlane::parse("full"), Some(FlowPlane::Full));
        assert_eq!(FlowPlane::parse("all"), None);
    }

    #[test]
    fn the_window_must_be_self_consistent() {
        let mut item = record();
        item.end = item.start + 30;
        assert_eq!(item.validate(), Err("window_length_mismatch"));

        let mut zero = record();
        zero.window_seconds = 0;
        zero.end = zero.start;
        assert_eq!(zero.validate(), Err("window_length_mismatch"));
    }

    #[test]
    fn port_filters_only_accept_canonical_decimal_u16() {
        assert!(valid_port("0"));
        assert!(valid_port("443"));
        assert!(valid_port("65535"));
        assert!(!valid_port(""));
        assert!(!valid_port("65536"));
        assert!(!valid_port("+80"));
        assert!(!valid_port("-1"));
        assert!(!valid_port("44 3"));
        assert_eq!(canonical_port("0443").as_deref(), Some("443"));
        assert_eq!(canonical_port("+80"), None);
    }

    #[test]
    fn only_collected_protocols_and_directions_pass() {
        let mut proto = record();
        proto.protocol = "47".to_string();
        assert_eq!(proto.validate(), Err("invalid_protocol"));

        let mut direction = record();
        direction.direction = "egress".to_string();
        assert_eq!(direction.validate(), Err("invalid_direction"));
    }

    #[test]
    fn identity_fields_are_required() {
        let mut item = record();
        item.ifname = String::new();
        assert_eq!(item.validate(), Err("missing_identity"));
    }
}
