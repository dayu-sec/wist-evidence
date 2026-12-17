//! 内网关注流记录的会话行（`wist.internal_flow/v1`，issue #68）。
//!
//! 与 `wist.host_flow` / `wist.nic_flow` 的 **60 秒窗口聚合**不同：这是**会话级**记录，
//! 一条记录覆盖一条连接的一个方向（`first_seen` / `last_seen`、`bytes` / `packets`），
//! 带命中的规则标识 `rule_id` 与连接来源（`traffic_role` / `instigated_by` /
//! `initiated_direction` / `tcp_flags`）。
//!
//! 形状的唯一权威在 `wist_contracts::internal_flow::InternalFlowRecord`（agentd 产出）。
//! 证据服务不依赖那个 crate：与 `flow.rs` 同一纪律 —— 只保留入库需要的字段，
//! 并在落库前**重新做一遍不变量检查**（稳定错误码与契约同值）。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::flow::{
    INITIATED_DIRECTIONS, INSTIGATED_BYS, ORIGIN_UNKNOWN, TCP_FLAGS_EVIDENCE, TRAFFIC_ROLES,
};

/// 内网关注流记录版本。
pub const RECORD_SCHEMA_INTERNAL_V1: &str = "wist.internal_flow/v1";

/// 会话级 `partial_reason` 闭集（与契约同值）。
pub const INTERNAL_PARTIAL_REASONS: [&str; 5] = [
    "session_started_mid_connection",
    "expired",
    "paused",
    "interface_changed",
    "shutdown",
];

fn timestamp_or_epoch(seconds: i64) -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(seconds, 0)
        .unwrap_or_else(|| DateTime::<Utc>::from_timestamp(0, 0).expect("epoch"))
}

#[derive(Debug, Clone, Deserialize)]
pub struct InternalFlowRecordIn {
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
    pub rule_id: String,
    pub traffic_role: String,
    pub instigated_by: String,
    pub initiated_direction: String,
    #[serde(default)]
    pub tcp_flags: Option<String>,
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
    /// 观测到的会话最早 / 最晚包时间（Unix 秒）。
    pub first_seen: i64,
    pub last_seen: i64,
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
}

impl InternalFlowRecordIn {
    /// 落库前的不变量检查（错误码与契约 `InternalFlowRecord::validate` 同口径）。
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.record_schema != RECORD_SCHEMA_INTERNAL_V1 {
            return Err("unsupported_record_schema");
        }
        if !TRAFFIC_ROLES.contains(&self.traffic_role.as_str()) {
            return Err("invalid_traffic_role");
        }
        if !INSTIGATED_BYS.contains(&self.instigated_by.as_str()) {
            return Err("invalid_instigated_by");
        }
        if !INITIATED_DIRECTIONS.contains(&self.initiated_direction.as_str()) {
            return Err("invalid_initiated_direction");
        }
        if self.traffic_role != "endpoint" && self.instigated_by != ORIGIN_UNKNOWN {
            return Err("instigated_by_requires_endpoint_role");
        }
        if let Some(flags) = self.tcp_flags.as_deref()
            && !TCP_FLAGS_EVIDENCE.contains(&flags)
        {
            return Err("invalid_tcp_flags");
        }
        if self.direction != "in" && self.direction != "out" {
            return Err("invalid_direction");
        }
        if !matches!(self.protocol.as_str(), "1" | "6" | "17" | "58") {
            return Err("invalid_protocol");
        }
        if self.rule_id.is_empty()
            || self.collector_instance_id.is_empty()
            || self.ifname.is_empty()
            || self.host_id.is_empty()
        {
            return Err("missing_identity");
        }
        if self.ifindex < 0 || self.first_seen < 0 || self.last_seen < 0 {
            return Err("invalid_numeric_field");
        }
        if self.last_seen < self.first_seen {
            return Err("session_time_reversed");
        }
        if let Some(reason) = self.partial_reason.as_deref()
            && !INTERNAL_PARTIAL_REASONS.contains(&reason)
        {
            return Err("invalid_partial_reason");
        }
        if self.partial_reason.is_some() && self.partial != Some(true) {
            return Err("partial_reason_requires_partial");
        }
        Ok(())
    }

    /// 诊断里的可读形式（不是入库键）。
    pub fn describe(&self) -> String {
        format!(
            "{} rule={} {} {}:{}-{}:{} @{}..{}",
            self.ifname,
            self.rule_id,
            self.direction,
            self.srcaddr,
            self.srcport,
            self.dstaddr,
            self.dstport,
            self.first_seen,
            self.last_seen
        )
    }

    /// 读侧的一行。
    pub(crate) fn to_row(&self) -> InternalFlowRow {
        InternalFlowRow {
            host_id: self.host_id.clone(),
            host_name: self.host_name.clone(),
            ifname: self.ifname.clone(),
            rule_id: self.rule_id.clone(),
            direction: self.direction.clone(),
            protocol: self.protocol.clone(),
            srcaddr: self.srcaddr.clone(),
            srcport: self.srcport.clone(),
            dstaddr: self.dstaddr.clone(),
            dstport: self.dstport.clone(),
            icmp_type: self.icmp_type.clone().filter(|value| !value.is_empty()),
            icmp_code: self.icmp_code.clone().filter(|value| !value.is_empty()),
            traffic_role: self.traffic_role.clone(),
            instigated_by: self.instigated_by.clone(),
            initiated_direction: self.initiated_direction.clone(),
            tcp_flags: self.tcp_flags.clone(),
            first_seen: timestamp_or_epoch(self.first_seen),
            last_seen: timestamp_or_epoch(self.last_seen),
            packets: i64::try_from(self.packets).unwrap_or(i64::MAX),
            bytes: i64::try_from(self.bytes).unwrap_or(i64::MAX),
            truncated: self.truncated,
            dropped: i32::try_from(self.dropped).unwrap_or(i32::MAX),
            partial: self.partial.unwrap_or(false),
            partial_reason: self.partial_reason.clone(),
        }
    }
}

/// 内网关注会话的筛选条件。时间范围按**重叠**判断：`last_seen >= since && first_seen < until`。
#[derive(Debug, Clone)]
pub struct InternalFlowQuery {
    pub host_id: Option<String>,
    pub rule_id: Option<String>,
    /// 对端地址：`srcaddr` 或 `dstaddr` 命中都算。
    pub peer: Option<String>,
    pub direction: Option<String>,
    pub protocol: Option<String>,
    /// 端口：源或宿任一侧命中。
    pub port: Option<String>,
    /// 对端端口：出站看 `dstport`、入站看 `srcport`。
    pub peer_port: Option<String>,
    pub exclude: Vec<String>,
    pub traffic_role: Option<String>,
    pub instigated_by: Option<String>,
    pub initiated_direction: Option<String>,
    pub since: DateTime<Utc>,
    pub until: DateTime<Utc>,
}

/// 查询返回的一条会话记录。
#[derive(Debug, Clone, Serialize)]
pub struct InternalFlowRow {
    pub host_id: String,
    pub host_name: Option<String>,
    pub ifname: String,
    pub rule_id: String,
    pub direction: String,
    pub protocol: String,
    pub srcaddr: String,
    pub srcport: String,
    pub dstaddr: String,
    pub dstport: String,
    pub icmp_type: Option<String>,
    pub icmp_code: Option<String>,
    pub traffic_role: String,
    pub instigated_by: String,
    pub initiated_direction: String,
    pub tcp_flags: Option<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub packets: i64,
    pub bytes: i64,
    pub truncated: bool,
    pub dropped: i32,
    pub partial: bool,
    pub partial_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InternalFlowPage {
    pub rows: Vec<InternalFlowRow>,
    pub next_cursor: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> InternalFlowRecordIn {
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
            local_addrs: vec!["10.118.0.14".to_string()],
            rule_id: "internal-watch".to_string(),
            traffic_role: "endpoint".to_string(),
            instigated_by: "local".to_string(),
            initiated_direction: "out".to_string(),
            tcp_flags: Some("syn".to_string()),
            direction: "out".to_string(),
            protocol: "6".to_string(),
            srcaddr: "10.118.0.14".to_string(),
            dstaddr: "10.118.0.20".to_string(),
            srcport: "50123".to_string(),
            dstport: "22".to_string(),
            icmp_type: None,
            icmp_code: None,
            first_seen: 1_789_469_760,
            last_seen: 1_789_469_820,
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
        }
    }

    #[test]
    fn a_documented_record_validates_and_maps_to_a_row() {
        let item = record();
        item.validate().expect("valid");
        let row = item.to_row();
        assert_eq!(row.rule_id, "internal-watch");
        assert_eq!(row.instigated_by, "local");
        assert_eq!(row.first_seen.timestamp(), 1_789_469_760);
        assert_eq!(row.last_seen.timestamp(), 1_789_469_820);
    }

    #[test]
    fn origin_invariants_match_the_contract() {
        let mut bad = record();
        bad.traffic_role = "forwarded".to_string();
        assert_eq!(bad.validate(), Err("instigated_by_requires_endpoint_role"));

        let mut unknown = record();
        unknown.traffic_role = "unknown".to_string();
        unknown.instigated_by = "unknown".to_string();
        unknown.initiated_direction = "unknown".to_string();
        unknown.tcp_flags = None;
        unknown.validate().expect("unknown origin is valid");

        let mut role = record();
        role.traffic_role = "nat".to_string();
        assert_eq!(role.validate(), Err("invalid_traffic_role"));

        let mut flags = record();
        flags.tcp_flags = Some("fin".to_string());
        assert_eq!(flags.validate(), Err("invalid_tcp_flags"));
    }

    #[test]
    fn session_time_and_partial_reason_are_checked() {
        let mut reversed = record();
        reversed.last_seen = reversed.first_seen - 1;
        assert_eq!(reversed.validate(), Err("session_time_reversed"));

        let mut partial = record();
        partial.partial = Some(true);
        partial.partial_reason = Some("expired".to_string());
        partial.validate().expect("valid partial");

        partial.partial_reason = Some("made_up".to_string());
        assert_eq!(partial.validate(), Err("invalid_partial_reason"));

        partial.partial_reason = Some("expired".to_string());
        partial.partial = None;
        assert_eq!(partial.validate(), Err("partial_reason_requires_partial"));
    }

    #[test]
    fn every_documented_partial_reason_is_accepted_and_empty_icmp_is_normalized() {
        for reason in INTERNAL_PARTIAL_REASONS {
            let mut item = record();
            item.partial = Some(true);
            item.partial_reason = Some(reason.to_string());
            item.validate()
                .unwrap_or_else(|err| panic!("{reason} 应当合法：{err}"));
        }

        let mut icmp = record();
        icmp.icmp_type = Some(String::new());
        icmp.icmp_code = Some(String::new());
        let row = icmp.to_row();
        assert!(row.icmp_type.is_none());
        assert!(row.icmp_code.is_none());
    }

    #[test]
    fn schema_identity_and_direction_are_checked() {
        let mut schema = record();
        schema.record_schema = "wist.internal_flow/v2".to_string();
        assert_eq!(schema.validate(), Err("unsupported_record_schema"));

        let mut rule = record();
        rule.rule_id = String::new();
        assert_eq!(rule.validate(), Err("missing_identity"));

        let mut direction = record();
        direction.direction = "egress".to_string();
        assert_eq!(direction.validate(), Err("invalid_direction"));
    }
}
