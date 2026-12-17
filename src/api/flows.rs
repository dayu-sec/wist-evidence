//! 写端点：主机流记录 / 网卡全流量记录的窗口行（`POST /internal/flows`）。
//!
//! 两种 `record_schema`，**字段集相同、口径不同**（见 `domain::flow::FlowPlane`）：
//! `wist.host_flow/v1` → `internet`（一端是公网），`wist.nic_flow/v1` → `full`（不做地址过滤）。
//! 同一张网卡可能两个面都被观测：两条记录 `bytes` 相同，但是**两行**，不得相加。
//!
//! 形状对齐**数据面能直接吐出来的东西**，与 `/internal/evidence` 同一套纪律：
//!
//! ```json
//! [{ "cust_id": "c-001", "body": "{\"record_schema\":\"wist.host_flow/v1\",...}" }]
//! ```
//!
//! - `cust_id`：OML 里 `read(tenant_id)`（租户绑定由网关写进数据面 `.env`）；
//! - `body`：契约对象的 **JSON 文本**（数据面不拆字段 —— 与事实/快照/报告同一条纪律）；
//!   直接给对象也接受（手工补投时省一次转义）。
//!
//! 为什么不复用 `/internal/evidence`：那条路径是「一份产物一个对象 + 索引行」，
//! 流记录是每主机每 60s 每五元组一条 —— 按对象存会造出百万级小对象
//! （见 `wist-design/doc/design/center/agent-flow-storage.md` §3 D4）。
//!
//! 三条与证据写端点一致的纪律：
//!
//! - 只有明文 HTTP（数据面 `http_sink` 没有 TLS 参数），租户来自 body 的 `cust_id`；
//! - **不静默丢**：字段不合法、客户没登记、条数超限都是 4xx 并把明细回给调用方；
//! - 后端错回 5xx（细节只进日志），让上游重试并最终落成可见的 rescue 文件。

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use crate::domain::internal_flow::{InternalFlowRecordIn, RECORD_SCHEMA_INTERNAL_V1};
use crate::domain::{FlowRecordIn, MAX_RECORDS_PER_WRITE};

use super::SinkState;

/// 数据面一条记录：客户 + 契约对象正文。
#[derive(Debug, Deserialize)]
struct FlowSinkRecord {
    cust_id: String,
    body: FlowBody,
}

/// 正文：数据面给的是 JSON **文本**（`body` 在 OML 里是 `chars`）；
/// 手工补投可能直接给对象，两种都收。
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum FlowBody {
    Text(String),
    Json(serde_json::Value),
}

impl FlowBody {
    fn into_value(self) -> Result<serde_json::Value, serde_json::Error> {
        match self {
            Self::Text(text) => serde_json::from_str(&text),
            Self::Json(value) => Ok(value),
        }
    }
}

/// 一条已解析的流记录：窗口聚合（host/nic v1/v2）或内网关注会话（internal_flow/v1）。
enum ParsedFlowRecord {
    Window(Box<FlowRecordIn>),
    Internal(Box<InternalFlowRecordIn>),
}

impl ParsedFlowRecord {
    fn from_value(value: serde_json::Value) -> Result<Self, String> {
        let schema = value
            .get("record_schema")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        // `wist.internal_flow/*` 统一定向到内网关注记录解析器：未知版本也能得到
        // 稳定的 `unsupported_record_schema`，而不是“缺 start 字段”之类的结构错误。
        if schema == RECORD_SCHEMA_INTERNAL_V1
            || schema == "wist.internal_flow"
            || schema.starts_with("wist.internal_flow/")
        {
            serde_json::from_value::<InternalFlowRecordIn>(value)
                .map(|record| Self::Internal(Box::new(record)))
                .map_err(|err| format!("body is not an InternalFlowRecord: {err}"))
        } else {
            serde_json::from_value::<FlowRecordIn>(value)
                .map(|record| Self::Window(Box::new(record)))
                .map_err(|err| format!("body is not a HostFlowRecord: {err}"))
        }
    }

    fn validate(&self) -> Result<(), &'static str> {
        match self {
            Self::Window(record) => record.validate(),
            Self::Internal(record) => record.validate(),
        }
    }

    fn describe(&self) -> String {
        match self {
            Self::Window(record) => record.describe(),
            Self::Internal(record) => record.describe(),
        }
    }
}

/// 同一客户本批里的两类记录（分别写两张表；任一校验失败整批不写）。
#[derive(Default)]
struct TenantBatch {
    window: Vec<FlowRecordIn>,
    internal: Vec<InternalFlowRecordIn>,
}

pub async fn write_flows(
    State(state): State<SinkState>,
    payload: Json<serde_json::Value>,
) -> Response {
    let records = match parse_records(payload.0) {
        Ok(records) => records,
        Err(message) => return bad_request("flow_body_invalid", &message, Vec::new()),
    };

    if records.is_empty() {
        return bad_request(
            "flow_records_empty",
            "records must not be empty",
            Vec::new(),
        );
    }
    if records.len() > MAX_RECORDS_PER_WRITE {
        // **截断是最坏的失败形状**：调用方以为写完了。超过上限就整批拒。
        return bad_request(
            "flow_batch_too_large",
            &format!(
                "{} records exceed the per-request limit of {MAX_RECORDS_PER_WRITE}",
                records.len()
            ),
            Vec::new(),
        );
    }

    // 先查客户登记（部署/接入错，优先于逐条校验）：未登记就没有落点，
    // 回一个能一眼看懂的 code，而不是混在 `flow_record_invalid` 里。
    let mut unregistered = Vec::new();
    for (index, (cust_id, _)) in records.iter().enumerate() {
        let cust_id = cust_id.trim();
        if cust_id.is_empty() {
            unregistered.push(format!("record #{index}: missing cust_id"));
        } else if state.service.backends().flows_for(cust_id).is_none() {
            unregistered.push(format!(
                "record #{index}: cust_id {cust_id} has no [[storage.cell]] in this deployment"
            ));
        }
    }
    if !unregistered.is_empty() {
        return bad_request(
            "flow_customer_unregistered",
            "cust_id must match a [[storage.cell]] in this deployment",
            unregistered,
        );
    }

    // 逐条校验 + 按客户分组（一批理论上只属于一个客户，但不为此拒绝整批：
    // 混批时按客户各写各的）。
    let mut failures = Vec::new();
    let mut by_tenant: BTreeMap<String, TenantBatch> = BTreeMap::new();
    for (index, (cust_id, body)) in records.into_iter().enumerate() {
        let cust_id = cust_id.trim().to_string();
        let value = match body.into_value() {
            Ok(value) => value,
            Err(err) => {
                failures.push(format!("record #{index}: body is not a flow record: {err}"));
                continue;
            }
        };
        let record = match ParsedFlowRecord::from_value(value) {
            Ok(record) => record,
            Err(err) => {
                failures.push(format!("record #{index}: {err}"));
                continue;
            }
        };
        if let Err(code) = record.validate() {
            failures.push(format!("record #{index} ({}): {code}", record.describe()));
            continue;
        }
        let batch = by_tenant.entry(cust_id).or_default();
        match record {
            ParsedFlowRecord::Window(record) => batch.window.push(*record),
            ParsedFlowRecord::Internal(record) => batch.internal.push(*record),
        }
    }
    if !failures.is_empty() {
        // 整批不写：写一半会让"重试"变成部分覆盖，排查时对不上。
        return bad_request(
            "flow_record_invalid",
            "one or more records failed validation",
            failures,
        );
    }

    let mut accepted = 0usize;
    let mut partitions = 0usize;
    for (cust_id, batch) in &by_tenant {
        let Some(store) = state.service.backends().flows_for(cust_id) else {
            // 上面已经查过一次；这里只防御"两次之间 cell 被换掉"。
            return bad_request(
                "flow_customer_unregistered",
                &format!("cust_id {cust_id} is no longer registered"),
                Vec::new(),
            );
        };
        if !batch.window.is_empty() {
            match store.insert_batch(cust_id, &batch.window).await {
                Ok(outcome) => {
                    accepted += outcome.accepted;
                    partitions += outcome.partitions;
                }
                Err(error) => return upstream_write_failed(cust_id, error),
            }
        }
        if !batch.internal.is_empty() {
            match store.insert_internal_batch(cust_id, &batch.internal).await {
                Ok(outcome) => {
                    accepted += outcome.accepted;
                    partitions += outcome.partitions;
                }
                Err(error) => return upstream_write_failed(cust_id, error),
            }
        }
    }

    (
        StatusCode::OK,
        Json(json!({
            "accepted": accepted,
            // 本次新建的分区数：只在第一次见到某一天时非 0，巡检时有用。
            "partitions": partitions,
        })),
    )
        .into_response()
}

fn upstream_write_failed(cust_id: &str, error: crate::infra::FlowError) -> Response {
    // 细节（SQL / 连接串片段 / 表名）只进日志，不回给数据面。
    log::error!("flow_write_failed: cust_id={cust_id} {error}");
    (
        StatusCode::BAD_GATEWAY,
        Json(json!({
            "error": {
                "code": "flow_write_failed",
                "message": "internal error while storing the flow records",
            }
        })),
    )
        .into_response()
}

fn parse_records(payload: serde_json::Value) -> Result<Vec<(String, FlowBody)>, String> {
    let items = match payload {
        serde_json::Value::Array(items) => items,
        other => vec![other],
    };
    items
        .into_iter()
        .map(|item| {
            let record: FlowSinkRecord = serde_json::from_value(item)
                .map_err(|err| format!("not a flow sink record: {err}"))?;
            Ok((record.cust_id, record.body))
        })
        .collect()
}

fn bad_request(code: &str, message: &str, failures: Vec<String>) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "error": { "code": code, "message": message },
            "failures": failures,
        })),
    )
        .into_response()
}
