//! 读端点：主机流记录的查询（`GET /internal/flows`、`GET /internal/flows/peers`）。
//!
//! 与证据读同一套身份/租户纪律（见 [`super::read`]）：P0 由内网 TLS 终结层注入身份头，
//! 租户必须是调用方集合里的一个，未登记客户按「空结果」处理（不泄露存在性）。
//!
//! 两条与写端点不同的约定：
//!
//! - **时间范围必算**：缺省最近 1 小时，最长 31 天。超了让调用方按窗口切，不在服务端
//!   悄悄截断（截断会让调用方以为「就这些」）。
//! - **只读、不拼 SQL**：筛选全部是可空绑定参数，与索引列表同一个口径。

use std::net::IpAddr;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;

use crate::domain::flow::{
    DEFAULT_AGGREGATE_LIMIT, DEFAULT_QUERY_LIMIT, FlowAggregateQuery, FlowPlane, FlowQuery,
    INITIATED_DIRECTIONS, INSTIGATED_BYS, MAX_BUCKET_COUNT, MAX_BUCKET_SECONDS,
    MAX_QUERY_RANGE_SECONDS, MIN_BUCKET_SECONDS, TRAFFIC_ROLES, canonical_port,
};
use crate::domain::internal_flow::InternalFlowQuery;
use crate::service::ReadError;

use super::ReadState;
use super::read::{bad_request, principal_from_headers, unauthorized};

/// 默认时间窗：最近 1 小时（与设计稿 §7 一致）。
const DEFAULT_WINDOW: Duration = Duration::hours(1);

/// 一条记录的查询条件（查询串形状见设计稿 §7）。
#[derive(Debug, Default, Deserialize)]
pub struct FlowQueryParams {
    /// 可选：显式指定租户；缺省用调用方身份里的第一个。
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub host_id: Option<String>,
    /// 对端地址：`srcaddr` 或 `dstaddr` 命中都算。
    #[serde(default)]
    pub peer: Option<String>,
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    /// 逗号分隔的 IP：源或宿命中任一地址的行不返回（只看某一侧也不区分）。
    #[serde(default)]
    pub exclude: Option<String>,
    /// 字节下限：只返回 `bytes` **严格大于**该值的行（非负整数）。
    #[serde(default)]
    pub bytes_gt: Option<String>,
    /// 端口：源或宿任一侧命中。
    #[serde(default)]
    pub port: Option<String>,
    /// 对端端口：出站看 dstport、入站看 srcport。
    #[serde(default)]
    pub peer_port: Option<String>,
    // 来源筛选：`traffic_role` / `instigated_by` / `initiated_direction`。
    #[serde(default)]
    pub traffic_role: Option<String>,
    #[serde(default)]
    pub instigated_by: Option<String>,
    #[serde(default)]
    pub initiated_direction: Option<String>,
    /// 观测面：`internet`（默认，历史口径）/ `full` / `all`。
    ///
    /// 默认是 `internet` —— 这个端点一直只回「一端是公网」的记录，
    /// 全流量面是新数据，不能让老调用方在无感知的情况下看到口径变了。
    #[serde(default)]
    pub plane: Option<String>,
    /// RFC3339；缺省 `until - 1h`。
    #[serde(default)]
    pub since: Option<String>,
    /// RFC3339；缺省「现在」（半开区间上界）。
    #[serde(default)]
    pub until: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub cursor: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct PeerQueryParams {
    #[serde(default)]
    pub tenant: Option<String>,
    /// 必填：要看「谁连过这个地址」。
    #[serde(default)]
    pub addr: Option<String>,
    /// 观测面：`internet`（默认）/ `full`。
    #[serde(default)]
    pub plane: Option<String>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub until: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

/// `GET /internal/flows`：按时间倒序列出一个客户的窗口记录。
pub async fn list_flows(
    State(state): State<ReadState>,
    headers: HeaderMap,
    Query(params): Query<FlowQueryParams>,
) -> Response {
    let principal = match principal_from_headers(&state, &headers) {
        Some(principal) => principal,
        None => return unauthorized(),
    };
    let Some(fallback_tenant) = principal.tenant_ids.first().cloned() else {
        return unauthorized();
    };
    let tenant = params
        .tenant
        .filter(|value| !value.is_empty())
        .unwrap_or(fallback_tenant);
    let (since, until) = match time_range(params.since.as_deref(), params.until.as_deref()) {
        Ok(range) => range,
        Err(message) => return bad_request("flow_query_invalid", &message),
    };
    let direction = match parse_direction(params.direction) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let protocol = match parse_protocol(params.protocol) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let peer = match parse_peer(params.peer) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let exclude = match parse_exclude(params.exclude) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let port = match parse_port(params.port) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let peer_port = match parse_port(params.peer_port) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let traffic_role = match parse_traffic_role(params.traffic_role) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let instigated_by = match parse_instigated_by(params.instigated_by) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let initiated_direction = match parse_initiated_direction(params.initiated_direction) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    // 字节下限：非负整数，**严格大于**。`0` 等同不过滤（保留它，UI 不必特判）。
    // 先 trim 再校验：查询串里的前导 / 尾随空白不该变成 400（与 `exclude` 逐项 trim 同口径）。
    let bytes_gt = match params
        .bytes_gt
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        Some(raw) => match raw.parse::<u64>() {
            Ok(value) => Some(value),
            Err(_) => {
                return bad_request(
                    "flow_query_invalid",
                    "bytes_gt must be a non-negative integer",
                );
            }
        },
        None => None,
    };
    let filter = FlowQuery {
        host_id: params.host_id.filter(|value| !value.is_empty()),
        peer,
        direction,
        protocol,
        since,
        until,
        exclude,
        bytes_gt,
        port,
        peer_port,
        plane: match plane_filter(params.plane.as_deref()) {
            Ok(plane) => plane,
            Err(message) => return bad_request("flow_query_invalid", message),
        },
        traffic_role,
        instigated_by,
        initiated_direction,
    };
    match state
        .service
        .list_flows(
            &principal,
            &tenant,
            &filter,
            params.limit.unwrap_or(DEFAULT_QUERY_LIMIT),
            params.cursor.as_deref(),
        )
        .await
    {
        Ok(page) => Json(page).into_response(),
        Err(error) => flow_read_error(error),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct AggregateQueryParams {
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub host_id: Option<String>,
    #[serde(default)]
    pub peer: Option<String>,
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub port: Option<String>,
    #[serde(default)]
    pub peer_port: Option<String>,
    #[serde(default)]
    pub exclude: Option<String>,
    /// 来源筛选：`traffic_role` / `instigated_by` / `initiated_direction`。
    #[serde(default)]
    pub traffic_role: Option<String>,
    #[serde(default)]
    pub instigated_by: Option<String>,
    #[serde(default)]
    pub initiated_direction: Option<String>,
    /// 观测面：`internet`（默认）/ `full`。**不接受 `all`**（两面不得混算）。
    #[serde(default)]
    pub plane: Option<String>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub until: Option<String>,
    /// 边总字节（in+out）下限；低于它的边计入 `hidden_edges`。
    #[serde(default)]
    pub min_bytes: Option<String>,
    /// Top-N 上限，缺省 200，最大 500。
    #[serde(default)]
    pub limit: Option<usize>,
    /// 时间桶宽度（秒），缺省 300；范围 60..86400，且桶数不超过 1000。
    #[serde(default)]
    pub bucket_seconds: Option<String>,
}

/// `GET /internal/flows/aggregate`：流量拓扑的聚合视图（Top-N 边 + 时间桶）。
pub async fn aggregate_flows(
    State(state): State<ReadState>,
    headers: HeaderMap,
    Query(params): Query<AggregateQueryParams>,
) -> Response {
    let principal = match principal_from_headers(&state, &headers) {
        Some(principal) => principal,
        None => return unauthorized(),
    };
    let Some(fallback_tenant) = principal.tenant_ids.first().cloned() else {
        return unauthorized();
    };
    let tenant = params
        .tenant
        .filter(|value| !value.is_empty())
        .unwrap_or(fallback_tenant);
    let (since, until) = match time_range(params.since.as_deref(), params.until.as_deref()) {
        Ok(range) => range,
        Err(message) => return bad_request("flow_query_invalid", &message),
    };
    let direction = match parse_direction(params.direction) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let protocol = match parse_protocol(params.protocol) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let peer = match parse_peer(params.peer) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let exclude = match parse_exclude(params.exclude) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let port = match parse_port(params.port) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let peer_port = match parse_port(params.peer_port) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let traffic_role = match parse_traffic_role(params.traffic_role) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let instigated_by = match parse_instigated_by(params.instigated_by) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let initiated_direction = match parse_initiated_direction(params.initiated_direction) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let min_bytes = match params
        .min_bytes
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(raw) => match raw.parse::<u64>() {
            Ok(value) => value,
            Err(_) => {
                return bad_request(
                    "flow_query_invalid",
                    "min_bytes must be a non-negative integer",
                );
            }
        },
        None => 0,
    };
    let bucket_seconds = match params
        .bucket_seconds
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(raw) => match raw.parse::<i64>() {
            Ok(value) if (MIN_BUCKET_SECONDS..=MAX_BUCKET_SECONDS).contains(&value) => value,
            _ => {
                return bad_request(
                    "flow_query_invalid",
                    "bucket_seconds must be between 60 and 86400",
                );
            }
        },
        None => 300,
    };
    let range_seconds = (until - since).num_seconds();
    let bucket_count = (range_seconds + bucket_seconds - 1) / bucket_seconds;
    if bucket_count > MAX_BUCKET_COUNT {
        return bad_request(
            "flow_query_invalid",
            &format!(
                "time range needs more than {MAX_BUCKET_COUNT} buckets; increase bucket_seconds"
            ),
        );
    }
    let plane = match plane_single_filter(params.plane.as_deref()) {
        Ok(plane) => plane,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let query = FlowAggregateQuery {
        host_id: params.host_id.filter(|value| !value.is_empty()),
        peer,
        direction,
        protocol,
        port,
        peer_port,
        since,
        until,
        exclude,
        plane,
        min_bytes,
        limit: params.limit.unwrap_or(DEFAULT_AGGREGATE_LIMIT),
        bucket_seconds,
        traffic_role,
        instigated_by,
        initiated_direction,
    };
    match state
        .service
        .flow_aggregate(&principal, &tenant, &query)
        .await
    {
        Ok(page) => Json(page).into_response(),
        Err(error) => flow_read_error(error),
    }
}

/// 内网关注会话的查询条件（`GET /internal/flows/internal`）。
#[derive(Debug, Default, Deserialize)]
pub struct InternalFlowQueryParams {
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub host_id: Option<String>,
    /// 命中的规则 id。
    #[serde(default)]
    pub rule_id: Option<String>,
    #[serde(default)]
    pub peer: Option<String>,
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub port: Option<String>,
    #[serde(default)]
    pub peer_port: Option<String>,
    #[serde(default)]
    pub exclude: Option<String>,
    #[serde(default)]
    pub traffic_role: Option<String>,
    #[serde(default)]
    pub instigated_by: Option<String>,
    #[serde(default)]
    pub initiated_direction: Option<String>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub until: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub cursor: Option<String>,
}

/// `GET /internal/flows/internal`：内网关注会话记录（按时间倒序，时间窗按重叠判断）。
pub async fn list_internal_flows(
    State(state): State<ReadState>,
    headers: HeaderMap,
    Query(params): Query<InternalFlowQueryParams>,
) -> Response {
    let principal = match principal_from_headers(&state, &headers) {
        Some(principal) => principal,
        None => return unauthorized(),
    };
    let Some(fallback_tenant) = principal.tenant_ids.first().cloned() else {
        return unauthorized();
    };
    let tenant = params
        .tenant
        .filter(|value| !value.is_empty())
        .unwrap_or(fallback_tenant);
    let (since, until) = match time_range(params.since.as_deref(), params.until.as_deref()) {
        Ok(range) => range,
        Err(message) => return bad_request("flow_query_invalid", &message),
    };
    let direction = match parse_direction(params.direction) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let protocol = match parse_protocol(params.protocol) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let peer = match parse_peer(params.peer) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let exclude = match parse_exclude(params.exclude) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let port = match parse_port(params.port) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let peer_port = match parse_port(params.peer_port) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let traffic_role = match parse_traffic_role(params.traffic_role) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let instigated_by = match parse_instigated_by(params.instigated_by) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let initiated_direction = match parse_initiated_direction(params.initiated_direction) {
        Ok(value) => value,
        Err(message) => return bad_request("flow_query_invalid", message),
    };
    let filter = InternalFlowQuery {
        host_id: params.host_id.filter(|value| !value.is_empty()),
        rule_id: params.rule_id.filter(|value| !value.is_empty()),
        peer,
        direction,
        protocol,
        port,
        peer_port,
        exclude,
        traffic_role,
        instigated_by,
        initiated_direction,
        since,
        until,
    };
    match state
        .service
        .list_internal_flows(
            &principal,
            &tenant,
            &filter,
            params.limit.unwrap_or(DEFAULT_QUERY_LIMIT),
            params.cursor.as_deref(),
        )
        .await
    {
        Ok(page) => Json(page).into_response(),
        Err(error) => flow_read_error(error),
    }
}

/// `GET /internal/flows/peers?addr=`：谁连过这个地址（入站 `dstaddr` / 出站 `srcaddr`）。
pub async fn peers(
    State(state): State<ReadState>,
    headers: HeaderMap,
    Query(params): Query<PeerQueryParams>,
) -> Response {
    let principal = match principal_from_headers(&state, &headers) {
        Some(principal) => principal,
        None => return unauthorized(),
    };
    let Some(fallback_tenant) = principal.tenant_ids.first().cloned() else {
        return unauthorized();
    };
    let tenant = params
        .tenant
        .filter(|value| !value.is_empty())
        .unwrap_or(fallback_tenant);
    // 没有地址就没有问题可答：明确 400，而不是回一个空列表让人以为「没人连过」。
    let Some(addr) = params.addr.filter(|value| !value.is_empty()) else {
        return bad_request("flow_query_invalid", "addr is required");
    };
    let addr = if addr.parse::<IpAddr>().is_err() {
        return bad_request("flow_query_invalid", "addr must be an IP address");
    } else {
        // 同 `peer`：只校验、不改写（库里存的是原始文本）。
        addr
    };
    let (since, until) = match time_range(params.since.as_deref(), params.until.as_deref()) {
        Ok(range) => range,
        Err(message) => return bad_request("flow_query_invalid", &message),
    };
    match state
        .service
        .flow_peers(
            &principal,
            &tenant,
            &crate::service::FlowPeerQuery {
                // 对端反查也要分面：同一公网对端在两个面上有逐字相同的窗口。
                plane: match plane_peer_filter(params.plane.as_deref()) {
                    Ok(plane) => plane,
                    Err(message) => return bad_request("flow_query_invalid", message),
                },
                addr: &addr,
                since,
                until,
                limit: params.limit.unwrap_or(200),
            },
        )
        .await
    {
        Ok(hosts) => Json(serde_json::json!({ "hosts": hosts })).into_response(),
        Err(error) => flow_read_error(error),
    }
}

/// 解析 `plane`：缺省 `internet`（历史口径），`all` = 不过滤。
///
/// 为什么缺省不是 `all`：这个端点从上线起就只回「一端是公网」的记录，
/// 全流量面是后来才入库的新数据 —— 默认改口径会让所有老调用方在无感知的情况下变了语义。
fn plane_filter(raw: Option<&str>) -> Result<Option<FlowPlane>, &'static str> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        None => Ok(Some(FlowPlane::Internet)),
        Some("all") => Ok(None),
        Some(value) => FlowPlane::parse(value)
            .map(Some)
            .ok_or("plane must be one of internet/full/all"),
    }
}

/// 对端反查没有 `all`：两边都算是把两族字节加在一起，正是接口要避免的事。
fn plane_peer_filter(raw: Option<&str>) -> Result<FlowPlane, &'static str> {
    match plane_filter(raw)? {
        Some(plane) => Ok(plane),
        None => Err("plane must be internet or full for peer lookups"),
    }
}

/// 聚合视图也没有 `all`：两个面不得混算。
fn plane_single_filter(raw: Option<&str>) -> Result<FlowPlane, &'static str> {
    match plane_filter(raw)? {
        Some(plane) => Ok(plane),
        None => Err("plane must be internet or full for aggregated views"),
    }
}

fn parse_direction(raw: Option<String>) -> Result<Option<String>, &'static str> {
    match raw.filter(|value| !value.is_empty()) {
        Some(value) if value != "in" && value != "out" => Err("direction must be in or out"),
        other => Ok(other),
    }
}

fn parse_protocol(raw: Option<String>) -> Result<Option<String>, &'static str> {
    match raw.filter(|value| !value.is_empty()) {
        Some(value) if !matches!(value.as_str(), "1" | "6" | "17" | "58") => {
            Err("protocol must be one of 1/6/17/58")
        }
        other => Ok(other),
    }
}

fn parse_peer(raw: Option<String>) -> Result<Option<String>, &'static str> {
    match raw.filter(|value| !value.is_empty()) {
        Some(value) => {
            // **只校验、不改写**：库里存的是采集侧写入的原始文本，读侧若把它规范成
            // 另一种写法（IPv6 大小写 / 前导零），等值比较就会无缘无故不命中。
            if value.parse::<IpAddr>().is_err() {
                return Err("peer must be an IP address");
            }
            Ok(Some(value))
        }
        None => Ok(None),
    }
}

/// 排除地址：逗号分隔、逐项校验，**不改写**（与 `peer` 同一条纪律）。
fn parse_exclude(raw: Option<String>) -> Result<Vec<String>, &'static str> {
    let mut exclude = Vec::new();
    if let Some(raw) = raw.filter(|value| !value.is_empty()) {
        for item in raw.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            if item.parse::<IpAddr>().is_err() {
                return Err("exclude must be comma-separated IP addresses");
            }
            exclude.push(item.to_string());
        }
    }
    Ok(exclude)
}

fn parse_port(raw: Option<String>) -> Result<Option<String>, &'static str> {
    match raw.filter(|value| !value.is_empty()) {
        Some(value) => {
            let value = value.trim();
            match canonical_port(value) {
                Some(port) => Ok(Some(port)),
                None => Err("port must be an integer between 0 and 65535"),
            }
        }
        None => Ok(None),
    }
}

fn parse_closed_set(
    raw: Option<String>,
    allowed: &[&str],
    message: &'static str,
) -> Result<Option<String>, &'static str> {
    match raw.filter(|value| !value.is_empty()) {
        Some(value) if !allowed.contains(&value.as_str()) => Err(message),
        other => Ok(other),
    }
}

fn parse_traffic_role(raw: Option<String>) -> Result<Option<String>, &'static str> {
    parse_closed_set(
        raw,
        &TRAFFIC_ROLES,
        "traffic_role must be one of endpoint/forwarded/unknown",
    )
}

fn parse_instigated_by(raw: Option<String>) -> Result<Option<String>, &'static str> {
    parse_closed_set(
        raw,
        &INSTIGATED_BYS,
        "instigated_by must be one of local/remote/unknown",
    )
}

fn parse_initiated_direction(raw: Option<String>) -> Result<Option<String>, &'static str> {
    parse_closed_set(
        raw,
        &INITIATED_DIRECTIONS,
        "initiated_direction must be one of in/out/unknown",
    )
}

/// 解析时间范围：缺省最近 1 小时，区间必须正向且不超过 31 天。
fn time_range(
    since: Option<&str>,
    until: Option<&str>,
) -> Result<(DateTime<Utc>, DateTime<Utc>), String> {
    let until = parse_time(until)?.unwrap_or_else(Utc::now);
    let since = match parse_time(since)? {
        Some(value) => value,
        None => until - DEFAULT_WINDOW,
    };
    if since >= until {
        return Err("since must be earlier than until".to_string());
    }
    if (until - since).num_seconds() > MAX_QUERY_RANGE_SECONDS {
        return Err(format!(
            "time range must not exceed {} days",
            MAX_QUERY_RANGE_SECONDS / 86_400
        ));
    }
    Ok((since, until))
}

fn parse_time(raw: Option<&str>) -> Result<Option<DateTime<Utc>>, String> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        Some(value) => DateTime::parse_from_rfc3339(value)
            .map(|parsed| Some(parsed.with_timezone(&Utc)))
            .map_err(|_| format!("{value} is not an RFC3339 timestamp")),
        None => Ok(None),
    }
}

/// `GET /internal/flows/stats`：看板用的「流记录累计入库 + 最后一次写入」。
///
/// 与 `/internal/evidence/stats` 同一口径，但**不提供窗口计数**：`flow_window` 是窗口聚合表，
/// 没有 O(1) 的窗口 count（重发是同键覆盖），所以 `window_seconds` / `received` 恒为 null。
pub async fn stats(
    State(state): State<ReadState>,
    headers: HeaderMap,
    Query(params): Query<FlowStatsParams>,
) -> Response {
    let principal = match principal_from_headers(&state, &headers) {
        Some(principal) => principal,
        None => return unauthorized(),
    };
    let Some(fallback_tenant) = principal.tenant_ids.first().cloned() else {
        return unauthorized();
    };
    let tenant = params
        .tenant
        .filter(|value| !value.is_empty())
        .unwrap_or(fallback_tenant);
    match state.service.flow_ingest_totals(&principal, &tenant).await {
        Ok(totals) => Json(serde_json::json!({
            "window_seconds": serde_json::Value::Null,
            "received": serde_json::Value::Null,
            "total": totals.total,
            "last_at_ms": totals.last_at_ms,
        }))
        .into_response(),
        Err(error) => flow_read_error(error),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct FlowStatsParams {
    /// 可选：显式指定租户；缺省用调用方身份里的第一个。
    #[serde(default)]
    pub tenant: Option<String>,
}

/// 流记录的读错误：租户越界是 404（与证据读同一口径），后端错 5xx 且细节只进日志。
fn flow_read_error(error: ReadError) -> Response {
    match error {
        ReadError::NotFound | ReadError::Forbidden => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": { "code": "flow_not_visible", "message": "no flow data for this tenant" }
            })),
        )
            .into_response(),
        ReadError::Backend(detail) => {
            log::error!("flow_read_failed: {detail}");
            (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({
                    "error": {
                        "code": "flow_read_failed",
                        "message": "internal error while reading the flow records"
                    }
                })),
            )
                .into_response()
        }
        ReadError::Unsupported(message) => (
            StatusCode::NOT_IMPLEMENTED,
            Json(serde_json::json!({
                "error": { "code": "flow_read_unsupported", "message": message }
            })),
        )
            .into_response(),
    }
}
