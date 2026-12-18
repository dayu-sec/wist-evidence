//! 写端点：**三字段**（`cust_id` / `cmd_id` / `content`）+ 可选 `subject`。
//!
//! 三条来自数据面的事实（设计稿 §6.1）：
//! - 只有明文 HTTP，没有证书 → 认证先放宽，将来换 HTTPS 双向认证（mTLS）；
//! - 非 2xx 会重试并最终落 rescue 文件 → 只有"真的没存下"才回 5xx，重投一律 200；
//! - `batch_size` 可能 > 1 → 同时接受单对象与数组。
//!
//! 身份只有 `cust_id` 一个维度：租户就是客户，不再有第二层身份，也不需要 token 映射。

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use crate::domain::Kind;
use crate::domain::kind::Sensitivity;
use crate::service::{SimpleWrite, WriteError};
use wist_contracts::investigation::{
    INVESTIGATION_REPORT_SCHEMA_PREFIX, SELF_CHECK_REPORT_SCHEMA_V1, WATCH_FLOW_REPORT_SCHEMA_V1,
};

use super::SinkState;

pub async fn write_records(State(state): State<SinkState>, body: Bytes) -> Response {
    let records = match parse_records(&body) {
        Ok(records) => records,
        Err(error) => return error.into_response_for_write(),
    };

    let mut outcomes = Vec::with_capacity(records.len());
    for record in records {
        let subject = record
            .subject
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(&record.cust_id)
            .to_string();
        let profile = resolve_profile(
            state.default_kind,
            &state.default_schema,
            state.default_sensitivity,
            &record.content,
        );
        let result = state
            .service
            .write_simple(SimpleWrite {
                customer_id: record.cust_id,
                command_id: record.cmd_id,
                subject_id: subject,
                subject_type: "customer",
                kind: profile.kind,
                schema_id: profile.schema_id,
                sensitivity: profile.sensitivity,
                content: record.content.into_text(),
            })
            .await;
        match result {
            Ok(outcome) => outcomes.push(outcome),
            Err(error) => return error.into_response_for_write(),
        }
    }

    let duplicates = outcomes.iter().filter(|outcome| outcome.duplicate).count();
    (
        StatusCode::OK,
        Json(json!({
            "count": outcomes.len(),
            "duplicates": duplicates,
            "artifacts": outcomes,
        })),
    )
        .into_response()
}

/// 证据正文：给字符串就原样存，给 JSON 对象就序列化后存。
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Content {
    Text(String),
    Json(serde_json::Value),
}

impl Content {
    fn into_text(self) -> String {
        match self {
            Self::Text(text) => text,
            Self::Json(value) => value.to_string(),
        }
    }
}

/// 写端口的完整口径（kind / schema_id / sensitivity）。
///
/// 数据面 `agent_ivsrep` sink 把 IVSREP 帧的 `body` 原样当 `content` 投过来；报告头里的
/// `report_schema` 决定证据 `kind` 与保留策略（D3）：
/// - `wist.selfcheck.agent/v1` → `agent_diagnose_report`（paths）
/// - `wist.watchflow.report/v1` → `watch_flow_report`（paths）
/// - `wist.investigation.<topic>/v1` → `investigation_report`（按题面注册表取敏感度）
///
/// 其余（旧三字段 / 未知 schema）回退到部署默认值。
#[derive(Debug, Clone, PartialEq, Eq)]
struct WriteProfile {
    kind: Kind,
    schema_id: String,
    sensitivity: Sensitivity,
}

/// 固定 schema → (kind, sensitivity) 映射表（调查题面走 `wist.investigation.<topic>/v1` 前缀单独处理）。
const FIXED_SCHEMA_PROFILES: &[(&str, Kind, Sensitivity)] = &[
    (
        SELF_CHECK_REPORT_SCHEMA_V1,
        Kind::AgentDiagnoseReport,
        Sensitivity::Paths,
    ),
    (
        WATCH_FLOW_REPORT_SCHEMA_V1,
        Kind::WatchFlowReport,
        Sensitivity::Paths,
    ),
];

fn resolve_profile(
    default_kind: Kind,
    default_schema: &str,
    default_sensitivity: Sensitivity,
    content: &Content,
) -> WriteProfile {
    let head = report_head(content);
    if let Some(schema) = head.report_schema.as_deref() {
        if let Some((_, kind, sensitivity)) = FIXED_SCHEMA_PROFILES
            .iter()
            .find(|(known, _, _)| *known == schema)
        {
            return WriteProfile {
                kind: *kind,
                schema_id: schema.to_string(),
                sensitivity: *sensitivity,
            };
        }
        if schema
            .strip_prefix(INVESTIGATION_REPORT_SCHEMA_PREFIX)
            .is_some_and(|rest| rest.starts_with('.'))
        {
            return WriteProfile {
                kind: Kind::InvestigationReport,
                schema_id: schema.to_string(),
                sensitivity: investigation_sensitivity(&head, default_sensitivity),
            };
        }
    }
    WriteProfile {
        kind: default_kind,
        schema_id: default_schema.to_string(),
        sensitivity: report_sensitivity(default_kind, content, default_sensitivity),
    }
}

#[derive(Debug, Default)]
struct ReportHead {
    topic: Option<String>,
    sensitivity: Option<String>,
    report_schema: Option<String>,
}

/// 调查报告头的 `sensitivity` 决定保留期与可见范围（D3）。
///
/// 以**题面注册表**为准：按报告 `topic` 查 `INVESTIGATION_TOPICS`，报告体里声明的
/// `sensitivity` 只用于旧题面（已迁出 / 未知 topic）的兼容回退；两者不一致时记 warning
/// 并仍采用注册表，避免写端写错字段就让 `accounts`（identities）降成 metrics。
fn report_sensitivity(kind: Kind, content: &Content, default: Sensitivity) -> Sensitivity {
    if kind != Kind::InvestigationReport {
        return default;
    }
    let head = report_head(content);
    investigation_sensitivity(&head, default)
}

fn investigation_sensitivity(head: &ReportHead, default: Sensitivity) -> Sensitivity {
    let declared = head.sensitivity.as_deref().and_then(Sensitivity::parse);
    if let Some(topic) = head.topic.as_deref()
        && let Some(spec) = wist_contracts::investigation::investigation_topic(topic)
    {
        let registered = spec.sensitivity;
        if let Some(declared) = declared
            && declared != registered
        {
            log::warn!(
                "investigation_report_sensitivity_mismatch: topic={topic} declared={} registered={}",
                declared.as_str(),
                registered.as_str()
            );
        }
        return registered;
    }
    declared.unwrap_or(default)
}

/// 从报告头取 `topic` / `sensitivity` / `report_schema`（只需要这几个字符串，不整体克隆正文）。
fn report_head(content: &Content) -> ReportHead {
    let owned;
    let value = match content {
        Content::Json(value) => value,
        Content::Text(text) => match serde_json::from_str::<serde_json::Value>(text) {
            Ok(parsed) => {
                owned = parsed;
                &owned
            }
            Err(_) => return ReportHead::default(),
        },
    };
    let string_field = |key: &str| {
        value
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    ReportHead {
        topic: string_field("topic"),
        sensitivity: string_field("sensitivity"),
        report_schema: string_field("report_schema"),
    }
}

/// **三字段形状**：`cust_id` / `cmd_id` / `content`（`subject` 可选）。
#[derive(Debug, Deserialize)]
struct SimpleRecord {
    cust_id: String,
    cmd_id: String,
    /// 可选：覆盖主体标识（默认就是 `cust_id`）。
    #[serde(default)]
    subject: Option<String>,
    content: Content,
}

fn parse_records(body: &Bytes) -> Result<Vec<SimpleRecord>, WriteError> {
    let value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|_| WriteError::BadRequest("evidence_body_invalid"))?;
    match value {
        serde_json::Value::Array(items) => items
            .into_iter()
            .map(|item| {
                serde_json::from_value(item)
                    .map_err(|_| WriteError::BadRequest("evidence_record_invalid"))
            })
            .collect(),
        serde_json::Value::Object(_) => serde_json::from_value::<SimpleRecord>(value)
            .map(|record| vec![record])
            .map_err(|_| WriteError::BadRequest("evidence_record_invalid")),
        _ => Err(WriteError::BadRequest("evidence_record_invalid")),
    }
}

trait WriteErrorResponse {
    fn into_response_for_write(self) -> Response;
}

impl WriteErrorResponse for WriteError {
    fn into_response_for_write(self) -> Response {
        let (status, code, message) = match self {
            Self::BadRequest(code) => (StatusCode::BAD_REQUEST, code, "bad request".to_string()),
            Self::KindNotAllowed(kind) => (
                StatusCode::FORBIDDEN,
                "evidence_kind_not_allowed",
                format!("kind {kind} is not enabled in this deployment"),
            ),
            Self::TooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "evidence_body_too_large",
                "artifact exceeds the configured limit".to_string(),
            ),
            // 未登记客户没有落点：这是配置/接入错，不是临时故障，重试不会变好。
            Self::CustomerNotRegistered(cust_id) => (
                StatusCode::BAD_REQUEST,
                "evidence_customer_unregistered",
                format!(
                    "cust_id {cust_id} has no [[storage.cell]] in this deployment: \
                     check the cell list and that it matches the gateway-bound tenant_id"
                ),
            ),
            // 5xx 是**故意**的：让 sink 重试并最终把失败落成可见的 rescue 文件。
            // 但**细节只进日志**：后端原文里有宿主绝对路径 / errno / 桶名，
            // 不能回给数据面，否则就是一个免费的目录与磁盘状态探测器。
            Self::Backend(detail) => {
                log::error!("evidence_write_failed: {detail}");
                (
                    StatusCode::BAD_GATEWAY,
                    "evidence_write_failed",
                    "internal error while storing the artifact".to_string(),
                )
            }
        };
        error_response(status, code, message)
    }
}

fn error_response(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(json!({ "error": { "code": code, "message": message.into() } })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_sensitivity_comes_from_the_topic_registry() {
        // topic 在注册表里：即使报告头写错也不能降档。
        let wrong = Content::Json(serde_json::json!({
            "topic": "accounts",
            "sensitivity": "metrics"
        }));
        assert_eq!(
            report_sensitivity(Kind::InvestigationReport, &wrong, Sensitivity::Paths),
            Sensitivity::Identities
        );
        let correct = Content::Json(serde_json::json!({
            "topic": "telemetry-health",
            "sensitivity": "metrics"
        }));
        assert_eq!(
            report_sensitivity(Kind::InvestigationReport, &correct, Sensitivity::Paths),
            Sensitivity::Metrics
        );
        let text = Content::Text(r#"{"topic":"exposure","sensitivity":"identities"}"#.to_string());
        assert_eq!(
            report_sensitivity(Kind::InvestigationReport, &text, Sensitivity::Paths),
            Sensitivity::Paths
        );
    }

    #[test]
    fn report_sensitivity_falls_back_for_unknown_topics_and_missing_fields() {
        // 旧题面（已迁出注册表）兼容：先看报告头，再看部署默认值。
        let legacy = Content::Json(serde_json::json!({
            "topic": "process",
            "sensitivity": "metrics"
        }));
        assert_eq!(
            report_sensitivity(Kind::InvestigationReport, &legacy, Sensitivity::Paths),
            Sensitivity::Metrics
        );
        let missing = Content::Json(serde_json::json!({"topic": "disk"}));
        assert_eq!(
            report_sensitivity(Kind::InvestigationReport, &missing, Sensitivity::Paths),
            Sensitivity::Paths
        );
        let unknown = Content::Json(serde_json::json!({"sensitivity": "mystery"}));
        assert_eq!(
            report_sensitivity(Kind::InvestigationReport, &unknown, Sensitivity::Paths),
            Sensitivity::Paths
        );
        let text = Content::Text("not json".to_string());
        assert_eq!(
            report_sensitivity(Kind::InvestigationReport, &text, Sensitivity::Paths),
            Sensitivity::Paths
        );
        // 非调查报告保持部署默认值（新 kind 的保留期按 kind 推导）。
        let content = Content::Json(serde_json::json!({
            "topic": "accounts",
            "sensitivity": "metrics"
        }));
        assert_eq!(
            report_sensitivity(Kind::AgentDiagnoseReport, &content, Sensitivity::Paths),
            Sensitivity::Paths
        );
    }

    #[test]
    fn new_channel_schemas_route_to_their_kinds_and_sensitivities() {
        let self_check = Content::Json(serde_json::json!({
            "command": "diagnose",
            "report_schema": SELF_CHECK_REPORT_SCHEMA_V1,
            "judged": true
        }));
        let profile = resolve_profile(
            Kind::InvestigationReport,
            "wist.evidence/v1",
            Sensitivity::Metrics,
            &self_check,
        );
        assert_eq!(
            profile,
            WriteProfile {
                kind: Kind::AgentDiagnoseReport,
                schema_id: SELF_CHECK_REPORT_SCHEMA_V1.to_string(),
                sensitivity: Sensitivity::Paths,
            }
        );

        let watch_flow = Content::Text(
            serde_json::json!({
                "command": "watch_flow",
                "report_schema": WATCH_FLOW_REPORT_SCHEMA_V1,
                "judged": false,
            })
            .to_string(),
        );
        let profile = resolve_profile(
            Kind::InvestigationReport,
            "wist.evidence/v1",
            Sensitivity::Metrics,
            &watch_flow,
        );
        assert_eq!(profile.kind, Kind::WatchFlowReport);
        assert_eq!(profile.schema_id, WATCH_FLOW_REPORT_SCHEMA_V1);
        assert_eq!(profile.sensitivity, Sensitivity::Paths);

        // 调查通道：schema_id 取报告头，敏感度仍以题面注册表为准。
        let investigation = Content::Json(serde_json::json!({
            "topic": "accounts",
            "report_schema": "wist.investigation.accounts/v1",
            "sensitivity": "metrics"
        }));
        let profile = resolve_profile(
            Kind::InvestigationReport,
            "wist.evidence/v1",
            Sensitivity::Metrics,
            &investigation,
        );
        assert_eq!(profile.kind, Kind::InvestigationReport);
        assert_eq!(profile.schema_id, "wist.investigation.accounts/v1");
        assert_eq!(profile.sensitivity, Sensitivity::Identities);

        // 旧三字段 / 未知 report_schema：回收部署默认值（兼容旧行为）。
        let unknown = Content::Json(serde_json::json!({
            "report_schema": "wist.mystery/v9",
            "detail": "x"
        }));
        let profile = resolve_profile(
            Kind::InvestigationReport,
            "wist.evidence/v1",
            Sensitivity::Paths,
            &unknown,
        );
        assert_eq!(profile.kind, Kind::InvestigationReport);
        assert_eq!(profile.schema_id, "wist.evidence/v1");
        assert_eq!(profile.sensitivity, Sensitivity::Paths);
    }
}
