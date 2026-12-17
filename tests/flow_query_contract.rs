//! `/internal/flows` 与 `/internal/flows/peers` 的读契约：租户闸、时间窗、筛选、分页、聚合。
//!
//! 用内存后端（`MemoryFlowStore`）：验的是**端点的判定与形状**，SQL 的索引命中与
//! 分区裁剪留到真机（PG）验收。

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

use wist_evidence::api::{self, ReadState};
use wist_evidence::domain::Kind;
use wist_evidence::domain::flow::{
    FlowAggregateQuery, FlowPlane, FlowQuery, FlowRecordIn, RECORD_SCHEMA_NIC_V1, RECORD_SCHEMA_V1,
    RECORD_SCHEMA_V2,
};
use wist_evidence::domain::internal_flow::{InternalFlowRecordIn, RECORD_SCHEMA_INTERNAL_V1};
use wist_evidence::infra::{
    Backend, Backends, FlowStore, MemoryFlowStore, MemoryIndex, MemoryObjectStore,
};

const CUST: &str = "c-001";

fn record(
    start: i64,
    host: &str,
    direction: &str,
    src: &str,
    dst: &str,
    port: &str,
) -> FlowRecordIn {
    FlowRecordIn {
        record_schema: RECORD_SCHEMA_V1.to_string(),
        source: "host_ebpf".to_string(),
        coverage: "host_partial".to_string(),
        capture: "tc_egress".to_string(),
        collector_instance_id: format!("agent-{host}"),
        host_id: host.to_string(),
        host_name: Some(format!("{host}.corp")),
        kernel: None,
        ifname: "eth0".to_string(),
        ifindex: 2,
        if_mac: None,
        local_addrs: vec!["10.118.0.14".to_string()],
        direction: direction.to_string(),
        protocol: "6".to_string(),
        srcaddr: src.to_string(),
        dstaddr: dst.to_string(),
        srcport: port.to_string(),
        dstport: "443".to_string(),
        icmp_type: None,
        icmp_code: None,
        start,
        end: start + 60,
        window_seconds: 60,
        packets: 1,
        bytes: 100,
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

/// 读面的 router，外加预置好的存储（同一份 store 既是写入端也是查询端）。
fn read_router(flows: Arc<MemoryFlowStore>) -> Router {
    let service = Arc::new(wist_evidence::service::EvidenceService::with_backends(
        Arc::new(Backends::new(
            [(
                CUST.to_string(),
                Backend {
                    index: Arc::new(MemoryIndex::new()),
                    objects: Arc::new(MemoryObjectStore::new()),
                    flows,
                    bucket: "wist-evidence-test".to_string(),
                },
            )]
            .into_iter()
            .collect::<BTreeMap<_, _>>(),
        )),
        vec![Kind::InvestigationReport],
        1024 * 1024,
    ));
    api::read_router(ReadState {
        service,
        service_token: None,
    })
}

async fn seed(flows: &MemoryFlowStore) {
    let rows = vec![
        // host-1 出站两条（不同窗口）
        record(
            1_789_470_120,
            "host-1",
            "out",
            "10.118.0.14",
            "1.1.1.1",
            "50000",
        ),
        record(
            1_789_470_180,
            "host-1",
            "out",
            "10.118.0.14",
            "1.1.1.1",
            "50000",
        ),
        // host-2 入站一条（对端 1.1.1.1 就是它）
        record(
            1_789_470_240,
            "host-2",
            "in",
            "1.1.1.1",
            "10.118.0.25",
            "443",
        ),
        // 时间窗外的旧数据
        record(
            1_700_000_000,
            "host-1",
            "out",
            "10.118.0.14",
            "9.9.9.9",
            "50001",
        ),
    ];
    flows.insert_batch(CUST, &rows).await.expect("seed");
}

async fn get(app: &Router, uri: &str, tenant: Option<&str>) -> (StatusCode, Value) {
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(tenant) = tenant {
        builder = builder
            .header("x-evidence-tenant", tenant)
            .header("x-evidence-scopes", "evidence:read")
            .header("x-evidence-max-sensitivity", "paths");
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::empty()).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

const WINDOW: &str = "since=2026-09-15T00:00:00Z&until=2026-09-16T00:00:00Z";

#[tokio::test]
async fn rows_are_newest_first_and_filtered_by_window() {
    let flows = Arc::new(MemoryFlowStore::new());
    seed(&flows).await;
    let app = read_router(flows);

    let (status, body) = get(&app, &format!("/internal/flows?{WINDOW}"), Some(CUST)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows = body["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 3, "窗外的那条不该出现：{body}");
    assert_eq!(rows[0]["window_start"], "2026-09-15T11:04:00Z");
    assert_eq!(rows[0]["host_id"], "host-2");
    assert_eq!(body["next_cursor"], Value::Null);
}

#[tokio::test]
async fn host_direction_and_peer_filters_compose() {
    let flows = Arc::new(MemoryFlowStore::new());
    seed(&flows).await;
    let app = read_router(flows);

    let (status, body) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&host_id=host-1"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["rows"].as_array().unwrap().len(), 2);

    let (_, body) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&direction=in"),
        Some(CUST),
    )
    .await;
    assert_eq!(body["rows"].as_array().unwrap().len(), 1);
    assert_eq!(body["rows"][0]["host_id"], "host-2");

    // 对端筛选：两侧都算（host-1 出站、host-2 入站）。
    let (_, body) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&peer=1.1.1.1"),
        Some(CUST),
    )
    .await;
    assert_eq!(body["rows"].as_array().unwrap().len(), 3);
}

/// `exclude` / `bytes_gt` 从查询串进来：解析、边界、可叠加。
///
/// 这条锁的是接口层 —— 线上曾经“前端参数发了但服务端不认识”就是这个位置。
#[tokio::test]
async fn exclude_and_bytes_gt_are_parsed_and_applied() {
    let flows = Arc::new(MemoryFlowStore::new());
    let mut small = record(
        1_789_470_120,
        "host-a",
        "out",
        "10.118.0.14",
        "1.1.1.1",
        "50000",
    );
    small.bytes = 100;
    let mut medium = record(
        1_789_470_180,
        "host-b",
        "out",
        "10.118.0.14",
        "2.2.2.2",
        "50000",
    );
    medium.bytes = 300;
    let mut large = record(
        1_789_470_240,
        "host-c",
        "in",
        "1.1.1.1",
        "10.118.0.25",
        "443",
    );
    large.bytes = 2_000;
    flows
        .insert_batch(CUST, &[small, medium, large])
        .await
        .expect("seed");
    let app = read_router(flows);

    // 严格大于阈值：300 与 2000 留下，100 被滤掉。
    let (status, body) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&bytes_gt=256"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rows"].as_array().unwrap().len(), 2, "{body}");

    // 查询串里的空白不该变成 400。
    let (status, body) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&bytes_gt=%20256"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rows"].as_array().unwrap().len(), 2, "{body}");

    // 与 exclude 叠加：再去掉 2.2.2.2 那条。
    let (status, body) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&bytes_gt=256&exclude=2.2.2.2"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows = body["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{body}");
    assert_eq!(rows[0]["host_id"], "host-c");

    // 等于阈值不保留（严格大于）。
    let (status, body) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&bytes_gt=300"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rows"].as_array().unwrap().len(), 1, "{body}");
}

#[tokio::test]
async fn paging_uses_the_opaque_cursor() {
    let flows = Arc::new(MemoryFlowStore::new());
    seed(&flows).await;
    let app = read_router(flows);

    let (status, body) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&limit=2"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["rows"].as_array().unwrap().len(), 2);
    let cursor = body["next_cursor"].as_str().expect("cursor").to_string();

    let (_, page2) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&limit=2&cursor={cursor}"),
        Some(CUST),
    )
    .await;
    assert_eq!(page2["rows"].as_array().unwrap().len(), 1);
    assert_eq!(page2["next_cursor"], Value::Null);
}

#[tokio::test]
async fn a_bad_filter_is_a_400_not_an_empty_list() {
    let flows = Arc::new(MemoryFlowStore::new());
    seed(&flows).await;
    let app = read_router(flows);

    for query in [
        format!("/internal/flows?{WINDOW}&direction=sideways"),
        format!("/internal/flows?{WINDOW}&protocol=47"),
        format!("/internal/flows?{WINDOW}&peer=not-an-ip"),
        format!("/internal/flows?{WINDOW}&exclude=1.1.1"),
        format!("/internal/flows?{WINDOW}&exclude=1.1.1.1,nope"),
        format!("/internal/flows?{WINDOW}&bytes_gt=abc"),
        format!("/internal/flows?{WINDOW}&bytes_gt=-1"),
        format!("/internal/flows?{WINDOW}&bytes_gt=1.5"),
        format!("/internal/flows?{WINDOW}&plane=sideways"),
        "/internal/flows?since=2026-09-16T00:00:00Z&until=2026-09-15T00:00:00Z".to_string(),
        "/internal/flows?since=2025-01-01T00:00:00Z&until=2026-09-15T00:00:00Z".to_string(),
        "/internal/flows?since=yesterday".to_string(),
    ] {
        let (status, body) = get(&app, &query, Some(CUST)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert_eq!(body["error"]["code"], "flow_query_invalid", "{query}");
    }
}

#[tokio::test]
async fn the_tenant_gate_answers_404_and_unregistered_tenants_stay_empty() {
    let flows = Arc::new(MemoryFlowStore::new());
    seed(&flows).await;
    let app = read_router(flows);

    // 身份是 c-002，却指定 c-001：越界读 → 404（不泄露存在性）。
    let (status, body) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&tenant={CUST}"),
        Some("c-002"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // 身份里有 c-003 但它没登记：空页，不是错误。
    let (status, body) = get(&app, &format!("/internal/flows?{WINDOW}"), Some("c-003")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["rows"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn the_wrong_scope_is_404_even_with_a_valid_tenant() {
    let flows = Arc::new(MemoryFlowStore::new());
    seed(&flows).await;
    let app = read_router(flows);

    // 只有按类型细分的 scope：流量元数据不在它的范围内（见 `can_read_flows`）。
    let request = Request::builder()
        .method("GET")
        .uri(format!("/internal/flows?{WINDOW}"))
        .header("x-evidence-tenant", CUST)
        .header("x-evidence-scopes", "evidence:read:investigation_report")
        .header("x-evidence-max-sensitivity", "paths")
        .body(Body::empty())
        .expect("request");
    let response = app.clone().oneshot(request).await.expect("response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// 两个面同五元组、同窗口必须各存一行；列表默认只看 `internet`（历史口径）。
#[tokio::test]
async fn planes_coexist_and_the_list_defaults_to_internet() {
    let flows = Arc::new(MemoryFlowStore::new());
    let app = read_router(flows.clone());
    let internet = record(
        1_789_470_120,
        "host-1",
        "out",
        "10.118.0.14",
        "1.1.1.1",
        "50000",
    );
    // 同一张网卡、同一五元组、同一窗口：只有 `record_schema` 不同（采集共享、记录两份）。
    let mut overlay = internet.clone();
    overlay.record_schema = RECORD_SCHEMA_NIC_V1.to_string();
    flows
        .insert_batch(CUST, &[internet, overlay])
        .await
        .expect("seed");

    let (status, body) = get(&app, &format!("/internal/flows?{WINDOW}"), Some(CUST)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows = body["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 1, "默认只回公网面：{body}");
    assert_eq!(rows[0]["plane"], "internet");

    let (status, body) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&plane=full"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows = body["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 1, "{body}");
    assert_eq!(rows[0]["plane"], "full");

    let (status, body) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&plane=all"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["rows"].as_array().expect("rows").len(),
        2,
        "plane=all 才拿到两个面：{body}"
    );
}

/// 对端反查必须分面：同一对端的两个窗口逐字相同，混在一起会把字节算两遍。
#[tokio::test]
async fn peers_are_scoped_to_one_plane() {
    let flows = Arc::new(MemoryFlowStore::new());
    let app = read_router(flows.clone());
    let internet = record(
        1_789_470_120,
        "host-1",
        "out",
        "10.118.0.14",
        "1.1.1.1",
        "50000",
    );
    let mut overlay = internet.clone();
    overlay.record_schema = RECORD_SCHEMA_NIC_V1.to_string();
    flows
        .insert_batch(CUST, &[internet, overlay])
        .await
        .expect("seed");

    for (query, expected) in [
        (format!("/internal/flows/peers?addr=1.1.1.1&{WINDOW}"), 100),
        (
            format!("/internal/flows/peers?addr=1.1.1.1&plane=full&{WINDOW}"),
            100,
        ),
    ] {
        let (status, body) = get(&app, &query, Some(CUST)).await;
        assert_eq!(status, StatusCode::OK, "{query}: {body}");
        let hosts = body["hosts"].as_array().expect("hosts");
        assert_eq!(hosts.len(), 1, "{query}: {body}");
        assert_eq!(
            hosts[0]["bytes_out"], expected,
            "平面过滤不能把两个面加在一起：{query}: {body}"
        );
    }

    // 反查不提供 `all`：那正是“两族相加”。
    let (status, body) = get(
        &app,
        &format!("/internal/flows/peers?addr=1.1.1.1&plane=all&{WINDOW}"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "flow_query_invalid");
}

#[tokio::test]
async fn peers_split_inbound_and_outbound_per_host() {
    let flows = Arc::new(MemoryFlowStore::new());
    seed(&flows).await;
    let app = read_router(flows);

    let (status, body) = get(
        &app,
        &format!("/internal/flows/peers?addr=1.1.1.1&{WINDOW}"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let hosts = body["hosts"].as_array().expect("hosts");
    assert_eq!(hosts.len(), 2);
    // 按字节总和倒序：host-1 两条出站 200B，host-2 一条入站 100B。
    assert_eq!(hosts[0]["host_id"], "host-1");
    assert_eq!(hosts[0]["flows_out"], 2);
    assert_eq!(hosts[0]["bytes_out"], 200);
    assert_eq!(hosts[0]["flows_in"], 0);
    assert_eq!(hosts[1]["host_id"], "host-2");
    assert_eq!(hosts[1]["flows_in"], 1);
    assert_eq!(hosts[1]["bytes_in"], 100);

    // 没有地址 → 400，而不是「没人连过」。
    let (status, body) = get(&app, &format!("/internal/flows/peers?{WINDOW}"), Some(CUST)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn icmp_rows_keep_type_code_and_the_partial_flag() {
    let flows = Arc::new(MemoryFlowStore::new());
    // ICMP 没有端口（采集侧固定 `"0"`），type/code 与 partial 必须在行里回。
    let mut icmp = record(1_789_470_120, "host-1", "in", "8.8.8.8", "10.118.0.14", "0");
    icmp.protocol = "1".to_string();
    icmp.dstport = "0".to_string();
    icmp.icmp_type = Some("8".to_string());
    icmp.icmp_code = Some("0".to_string());
    icmp.partial = Some(true);
    icmp.partial_reason = Some("collector_started_mid_window".to_string());
    flows
        .insert_batch(CUST, std::slice::from_ref(&icmp))
        .await
        .expect("seed");
    let app = read_router(flows);

    let (status, body) = get(&app, &format!("/internal/flows?{WINDOW}"), Some(CUST)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let row = &body["rows"][0];
    assert_eq!(row["protocol"], "1");
    assert_eq!(row["ifname"], "eth0");
    assert_eq!(row["srcport"], "0");
    assert_eq!(row["icmp_type"], "8");
    assert_eq!(row["icmp_code"], "0");
    assert_eq!(row["partial"], true);
    assert_eq!(row["partial_reason"], "collector_started_mid_window");
}

#[tokio::test]
async fn limits_are_clamped_instead_of_rejected() {
    let flows = Arc::new(MemoryFlowStore::new());
    seed(&flows).await;
    let app = read_router(flows);

    // `limit=0` 夹到 1：不报错，也不回一整页（否则调用方会以为 0 生效了）。
    let (status, body) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&limit=0"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rows"].as_array().unwrap().len(), 1);
    assert!(body["next_cursor"].is_string());

    // 超过上限也照常（夹到 5000），不把调用方引到「参数没用」。
    let (status, body) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&limit=99999"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rows"].as_array().unwrap().len(), 3);
    assert_eq!(body["next_cursor"], Value::Null);
}

#[tokio::test]
async fn peers_respect_the_same_tenant_gates() {
    let flows = Arc::new(MemoryFlowStore::new());
    seed(&flows).await;
    let app = read_router(flows);

    // 身份是 c-002，指定 c-001：越界 → 404。
    let (status, body) = get(
        &app,
        &format!("/internal/flows/peers?addr=1.1.1.1&{WINDOW}&tenant={CUST}"),
        Some("c-002"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // 身份里有 c-003 但没登记：空结果，不是错误。
    let (status, body) = get(
        &app,
        &format!("/internal/flows/peers?addr=1.1.1.1&{WINDOW}"),
        Some("c-003"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["hosts"].as_array().unwrap().is_empty());
}

/// 内存实现的排序与 PG 的 `order by window_start desc, host_id…` 同口径：
/// 这条测试锁住「分页不会因为两端实现不同而漏行」。
#[tokio::test]
async fn memory_order_matches_the_documented_order() {
    let store = MemoryFlowStore::new();
    let rows = vec![
        record(1_789_470_120, "host-b", "out", "10.0.0.1", "1.1.1.1", "1"),
        record(1_789_470_120, "host-a", "out", "10.0.0.1", "1.1.1.1", "2"),
    ];
    store.insert_batch(CUST, &rows).await.expect("seed");
    let filter = FlowQuery {
        host_id: None,
        peer: None,
        direction: None,
        protocol: None,
        since: chrono::DateTime::from_timestamp(1_789_470_000, 0).expect("since"),
        until: chrono::DateTime::from_timestamp(1_789_471_000, 0).expect("until"),
        exclude: Vec::new(),
        bytes_gt: None,
        port: None,
        peer_port: None,
        traffic_role: None,
        instigated_by: None,
        initiated_direction: None,
        plane: None,
    };
    let page = store.query(CUST, &filter, 10, None).await.expect("query");
    assert_eq!(page[0].host_id, "host-a");
    assert_eq!(page[1].host_id, "host-b");
}

/// 排除地址：源或宿命中任一地址的行都不返回（空数组 = 不过滤）。
#[tokio::test]
async fn exclude_hides_rows_on_either_side() {
    let store = MemoryFlowStore::new();
    let rows = vec![
        record(1_789_470_120, "host-a", "out", "10.0.0.1", "1.1.1.1", "6"),
        record(1_789_470_120, "host-b", "in", "2.2.2.2", "10.0.0.9", "6"),
    ];
    store.insert_batch(CUST, &rows).await.expect("seed");

    let excluded = FlowQuery {
        host_id: None,
        peer: None,
        direction: None,
        protocol: None,
        since: chrono::DateTime::from_timestamp(1_789_470_000, 0).expect("since"),
        until: chrono::DateTime::from_timestamp(1_789_471_000, 0).expect("until"),
        exclude: vec!["1.1.1.1".to_string()],
        bytes_gt: None,
        port: None,
        peer_port: None,
        traffic_role: None,
        instigated_by: None,
        initiated_direction: None,
        plane: None,
    };
    let page = store.query(CUST, &excluded, 10, None).await.expect("query");
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].host_id, "host-b", "宿命中排除地址的行不返回");

    let unmatched = FlowQuery {
        exclude: vec!["9.9.9.9".to_string()],
        ..excluded
    };
    let page = store
        .query(CUST, &unmatched, 10, None)
        .await
        .expect("query");
    assert_eq!(page.len(), 2, "没有命中的排除地址不影响结果");
}

/// 字节下限：只保留 `bytes` **严格大于**阈值的行（`None` = 不过滤）。
#[tokio::test]
async fn bytes_gt_drops_small_windows() {
    let store = MemoryFlowStore::new();
    let mut small = record(1_789_470_120, "host-a", "out", "10.0.0.1", "1.1.1.1", "6");
    small.bytes = 100;
    let mut big = record(1_789_470_120, "host-b", "out", "10.0.0.2", "2.2.2.2", "17");
    big.bytes = 1_024;
    store.insert_batch(CUST, &[small, big]).await.expect("seed");

    let filter = FlowQuery {
        host_id: None,
        peer: None,
        direction: None,
        protocol: None,
        since: chrono::DateTime::from_timestamp(1_789_470_000, 0).expect("since"),
        until: chrono::DateTime::from_timestamp(1_789_471_000, 0).expect("until"),
        exclude: Vec::new(),
        bytes_gt: Some(256),
        port: None,
        peer_port: None,
        traffic_role: None,
        instigated_by: None,
        initiated_direction: None,
        plane: None,
    };
    let page = store.query(CUST, &filter, 10, None).await.expect("query");
    assert_eq!(page.len(), 1);
    assert_eq!(page[0].host_id, "host-b", "小流量窗口被滤掉");

    let inclusive = FlowQuery {
        bytes_gt: Some(1_023),
        ..filter.clone()
    };
    let page = store
        .query(CUST, &inclusive, 10, None)
        .await
        .expect("query");
    assert_eq!(page.len(), 1, "阈值以下才滤，1024 字节的行保留");

    let boundary = FlowQuery {
        bytes_gt: Some(1_024),
        ..filter
    };
    let page = store.query(CUST, &boundary, 10, None).await.expect("query");
    assert!(page.is_empty(), "strictly greater：等于阈值不保留");
}

/// `/internal/flows/stats`：看板要的是「库里有多少 + 最后一次什么时候」。
///
/// 累计计数由 `FlowStore::stats` 给出（PG 落小表、读取 O(1)）：这里验形状、
/// 租户闸，以及「窗口计数不提供」这件事（`received` 恒 null，页面按这一路没有累计口径处理）。
#[tokio::test]
async fn flow_stats_reports_seeded_total_and_refuses_other_tenants() {
    let flows = Arc::new(MemoryFlowStore::new());
    seed(&flows).await;
    let app = read_router(flows);

    let (status, body) = get(&app, "/internal/flows/stats", Some(CUST)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["total"].as_u64(), Some(4));
    assert!(body["last_at_ms"].as_i64().is_some_and(|at| at > 0));
    assert!(body["received"].is_null());
    assert!(body["window_seconds"].is_null());

    // 调用方身份里没有的租户：404，不泄露存在性。
    let (status, _) = get(&app, "/internal/flows/stats?tenant=c-999", Some(CUST)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// ── 聚合视图（`/internal/flows/aggregate`） ──────────────────────────────────

/// 聚合边 = 同一 `(host, peer, protocol, peer_port)` 的 in/out 分向累加；
/// `hidden_edges` 只影响返回哪些边，不改变 `total_edges`，展开靠把阈值调回 0。
#[tokio::test]
async fn aggregate_merges_windows_and_splits_in_out() {
    let flows = Arc::new(MemoryFlowStore::new());
    seed(&flows).await;
    let app = read_router(flows);

    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}&bucket_seconds=300"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["plane"], "internet");
    assert_eq!(body["total_edges"], 2, "{body}");
    assert_eq!(body["hidden_edges"], 0, "{body}");
    assert_eq!(body["truncated"], false, "{body}");

    let edges = body["edges"].as_array().expect("edges");
    assert_eq!(edges.len(), 2);
    // 按总字节降序：host-1 两条出站共 200B 在前。
    assert_eq!(edges[0]["host_id"], "host-1");
    assert_eq!(edges[0]["peer_addr"], "1.1.1.1");
    assert_eq!(edges[0]["protocol"], "6");
    assert_eq!(edges[0]["peer_port"], "443");
    assert_eq!(edges[0]["bytes_out"], 200);
    assert_eq!(edges[0]["packets_out"], 2);
    assert_eq!(edges[0]["windows_out"], 2);
    assert_eq!(edges[0]["bytes_in"], 0);
    assert_eq!(edges[0]["initiator"], "unknown");

    assert_eq!(edges[1]["host_id"], "host-2");
    assert_eq!(edges[1]["bytes_in"], 100);
    assert_eq!(edges[1]["windows_in"], 1);
    assert_eq!(edges[1]["bytes_out"], 0);

    // 时间桶：两条窗口落在同一个 300s 桶（11:00:00Z 开始）。
    let buckets = body["buckets"].as_array().expect("buckets");
    assert_eq!(buckets.len(), 1, "{body}");
    assert_eq!(buckets[0]["start"], "2026-09-15T11:00:00Z");
    assert_eq!(buckets[0]["bytes_out"], 200);
    assert_eq!(buckets[0]["bytes_in"], 100);
    assert_eq!(buckets[0]["peers"], 1, "同一对端只算一次");

    // 方向筛选：只有 host-2 的入站边。
    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}&direction=in"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_edges"], 1, "{body}");
    assert_eq!(body["edges"][0]["host_id"], "host-2");
    assert_eq!(body["edges"][0]["bytes_in"], 100);

    // 阈值：隐藏 100B 的 host-2 边，但总数仍报 2；阈值调到 0 立即恢复。
    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}&min_bytes=150"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_edges"], 2);
    assert_eq!(body["hidden_edges"], 1);
    assert_eq!(body["edges"].as_array().unwrap().len(), 1);
    assert_eq!(body["edges"][0]["host_id"], "host-1");

    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}&min_bytes=0"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["hidden_edges"], 0);
    assert_eq!(body["edges"].as_array().unwrap().len(), 2);

    // Top-N：达到阈值的边超过 limit 时明确标记 truncated；limit=0 被夹到 1。
    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}&limit=1"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["edges"].as_array().unwrap().len(), 1);
    assert_eq!(body["truncated"], true);
    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}&limit=0"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["edges"].as_array().unwrap().len(),
        1,
        "limit 夹到 1：{body}"
    );
}

/// 聚合视图与列表同口径筛选：`port`（任一侧）/`peer_port`（对端侧）。
#[tokio::test]
async fn aggregate_filters_by_peer_and_peer_port() {
    let flows = Arc::new(MemoryFlowStore::new());
    let app = read_router(flows.clone());
    let mk = |start: i64, port: &str, bytes: u64| {
        let mut row = record(start, "host-1", "out", "10.118.0.14", "1.1.1.1", "50000");
        row.dstport = port.to_string();
        row.bytes = bytes;
        row
    };
    flows
        .insert_batch(
            CUST,
            &[mk(1_789_470_120, "443", 100), mk(1_789_470_180, "80", 300)],
        )
        .await
        .expect("seed");

    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}&peer_port=80"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let edges = body["edges"].as_array().unwrap();
    assert_eq!(edges.len(), 1, "{body}");
    assert_eq!(edges[0]["peer_port"], "80");
    assert_eq!(edges[0]["bytes_out"], 300);

    // 任意一侧命中：本端端口 50000 两条都在。
    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}&port=50000"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_edges"], 2, "{body}");

    // 列表也支持同一组端口筛选（详情下钻用 `peer_port` 精确收口）。
    let (status, body) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&peer_port=443"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rows"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["rows"][0]["dstport"], "443");

    // 前导零规范成十进制，仍能命中库里存的 `"50000"`。
    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}&port=050000"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_edges"], 2, "{body}");
}

/// 聚合必须单面：`plane=all` 会重复计字节，直接 400；桶宽与桶数也要校验。
#[tokio::test]
async fn aggregate_is_single_plane_and_validates_bucket_params() {
    let flows = Arc::new(MemoryFlowStore::new());
    let app = read_router(flows.clone());
    let internet = record(
        1_789_470_120,
        "host-1",
        "out",
        "10.118.0.14",
        "1.1.1.1",
        "50000",
    );
    let mut full = internet.clone();
    full.record_schema = RECORD_SCHEMA_NIC_V1.to_string();
    flows
        .insert_batch(CUST, &[internet, full])
        .await
        .expect("seed");

    for (query, expected_plane) in [
        (format!("/internal/flows/aggregate?{WINDOW}"), "internet"),
        (
            format!("/internal/flows/aggregate?{WINDOW}&plane=full"),
            "full",
        ),
    ] {
        let (status, body) = get(&app, &query, Some(CUST)).await;
        assert_eq!(status, StatusCode::OK, "{query}: {body}");
        assert_eq!(body["plane"], expected_plane);
        let edges = body["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 1, "{query}: {body}");
        assert_eq!(
            edges[0]["bytes_out"], 100,
            "两个面不得相加：{query}: {body}"
        );
    }

    for query in [
        format!("/internal/flows/aggregate?{WINDOW}&plane=all"),
        format!("/internal/flows/aggregate?{WINDOW}&bucket_seconds=30"),
        format!("/internal/flows/aggregate?{WINDOW}&bucket_seconds=abc"),
        format!("/internal/flows/aggregate?{WINDOW}&min_bytes=-1"),
        format!("/internal/flows/aggregate?{WINDOW}&port=notaport"),
        format!("/internal/flows/aggregate?{WINDOW}&port=65536"),
        format!("/internal/flows/aggregate?{WINDOW}&port=%2B80"),
        format!("/internal/flows/aggregate?{WINDOW}&peer_port=65536"),
        format!("/internal/flows/aggregate?{WINDOW}&bucket_seconds=86401"),
        format!("/internal/flows/aggregate?{WINDOW}&protocol=47"),
        // 24 小时 / 60 秒 = 1440 桶 > 1000 上限。
        "/internal/flows/aggregate?since=2026-09-15T00:00:00Z&until=2026-09-16T00:00:00Z&bucket_seconds=60"
            .to_string(),
        // 1001 桶也超过上限。
        "/internal/flows/aggregate?since=2026-09-15T00:00:00Z&until=2026-09-15T16:41:00Z&bucket_seconds=60"
            .to_string(),
    ] {
        let (status, body) = get(&app, &query, Some(CUST)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert_eq!(
            body["error"]["code"], "flow_query_invalid",
            "{query}: {body}"
        );
    }

    // 恰好 1000 桶允许（上限是「不超过」）。
    let (status, body) = get(
        &app,
        "/internal/flows/aggregate?since=2026-09-15T00:00:00Z&until=2026-09-15T16:40:00Z&bucket_seconds=60",
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// 聚合的同口径筛选组合、阈值边界（等于阈值可见）与时间桶对齐。
#[tokio::test]
async fn aggregate_filters_compose_and_threshold_boundaries() {
    let flows = Arc::new(MemoryFlowStore::new());
    let app = read_router(flows.clone());
    let mut a = record(
        1_789_470_120,
        "host-1",
        "out",
        "10.0.0.1",
        "1.1.1.1",
        "50000",
    );
    a.bytes = 100;
    let mut b = record(
        1_789_470_180,
        "host-1",
        "out",
        "10.0.0.1",
        "1.1.1.1",
        "50001",
    );
    b.bytes = 60;
    b.protocol = "17".to_string();
    b.dstport = "53".to_string();
    let mut c = record(
        1_789_470_240,
        "host-2",
        "out",
        "10.0.0.2",
        "1.1.1.1",
        "50002",
    );
    c.bytes = 80;
    c.dstport = "80".to_string();
    let mut d = record(
        1_789_470_300,
        "host-1",
        "out",
        "10.0.0.1",
        "2.2.2.2",
        "50003",
    );
    d.bytes = 40;
    flows.insert_batch(CUST, &[a, b, c, d]).await.expect("seed");

    // host_id + direction + protocol 组合。
    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}&host_id=host-1&direction=out&protocol=6"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_edges"], 2, "仅 host-1 的 TCP 出站边：{body}");
    let edges = body["edges"].as_array().unwrap();
    assert_eq!(edges[0]["peer_addr"], "1.1.1.1");
    assert_eq!(edges[0]["bytes_out"], 100);
    assert_eq!(edges[1]["peer_addr"], "2.2.2.2");
    assert_eq!(edges[1]["bytes_out"], 40);

    // peer 与 exclude 同口径：peer 命中保留，exclude 命中丢掉。
    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}&peer=1.1.1.1"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_edges"], 3, "三条对端是 1.1.1.1：{body}");
    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}&exclude=1.1.1.1"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_edges"], 1, "只剩 2.2.2.2：{body}");
    assert_eq!(body["edges"][0]["peer_addr"], "2.2.2.2");

    // 阈值边界：total == min_bytes 可见，小于才隐藏。
    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}&min_bytes=40"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["hidden_edges"], 0, "40 字节边等于阈值应可见：{body}");
    assert_eq!(body["edges"].as_array().unwrap().len(), 4);
    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}&min_bytes=41"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_edges"], 4);
    assert_eq!(body["hidden_edges"], 1, "40 字节边低于 41 被隐藏：{body}");
    assert_eq!(body["edges"].as_array().unwrap().len(), 3);

    // 时间桶：300s 桶把 11:02/03/04 合在一起，11:05 单独一桶；60s 则每行一桶。
    // 用 15 分钟小窗口，避免 24h / 60s 超出 1000 桶上限。
    const SHORT_WINDOW: &str = "since=2026-09-15T11:00:00Z&until=2026-09-15T11:15:00Z";
    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{SHORT_WINDOW}&bucket_seconds=300"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let buckets = body["buckets"].as_array().unwrap();
    assert_eq!(buckets.len(), 2, "{body}");
    assert_eq!(buckets[0]["start"], "2026-09-15T11:00:00Z");
    assert_eq!(buckets[1]["start"], "2026-09-15T11:05:00Z");
    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{SHORT_WINDOW}&bucket_seconds=60"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["buckets"].as_array().unwrap().len(), 4, "{body}");
    let buckets = body["buckets"].as_array().unwrap();
    assert_eq!(buckets[0]["start"], "2026-09-15T11:02:00Z");
    assert_eq!(buckets[3]["start"], "2026-09-15T11:05:00Z");
}

/// 内存存储的聚合也按租户隔离。
#[tokio::test]
async fn aggregate_is_scoped_to_the_calling_tenant() {
    let store = MemoryFlowStore::new();
    let row = record(
        1_789_470_120,
        "host-1",
        "out",
        "10.0.0.1",
        "1.1.1.1",
        "50000",
    );
    store.insert_batch("c-001", &[row]).await.expect("seed");
    let query = FlowAggregateQuery {
        host_id: None,
        peer: None,
        direction: None,
        protocol: None,
        port: None,
        peer_port: None,
        traffic_role: None,
        instigated_by: None,
        initiated_direction: None,
        since: chrono::DateTime::from_timestamp(1_789_470_000, 0).expect("since"),
        until: chrono::DateTime::from_timestamp(1_789_471_000, 0).expect("until"),
        exclude: Vec::new(),
        plane: FlowPlane::Internet,
        min_bytes: 0,
        limit: 10,
        bucket_seconds: 300,
    };
    let mine = store.aggregate("c-001", &query).await.expect("mine");
    assert_eq!(mine.total_edges, 1);
    let other = store.aggregate("c-002", &query).await.expect("other");
    assert_eq!(other.total_edges, 0);
    assert!(other.edges.is_empty());
}

/// 聚合视图的租户闸、scope 闸、覆盖标记与空租户行为与 `/internal/flows` 一致。
#[tokio::test]
async fn aggregate_respects_tenant_gates_and_reports_coverage() {
    let flows = Arc::new(MemoryFlowStore::new());
    let mut partial = record(
        1_789_470_120,
        "host-1",
        "out",
        "10.118.0.14",
        "1.1.1.1",
        "50000",
    );
    partial.partial = Some(true);
    partial.partial_reason = Some("started_mid_window".to_string());
    partial.truncated = true;
    flows.insert_batch(CUST, &[partial]).await.expect("seed");
    let app = read_router(flows);

    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["coverage"]["truncated_windows"], 1, "{body}");
    assert_eq!(body["coverage"]["partial_windows"], 1, "{body}");

    // 越界租户 → 404；未登记租户 → 空聚合（不是错误）。
    let (status, _) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}&tenant={CUST}"),
        Some("c-002"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}"),
        Some("c-003"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_edges"], 0);
    assert!(body["edges"].as_array().unwrap().is_empty());
    assert!(body["buckets"].as_array().unwrap().is_empty());

    // 只有细分 scope：流量不在范围内 → 404。
    let request = Request::builder()
        .method("GET")
        .uri(format!("/internal/flows/aggregate?{WINDOW}"))
        .header("x-evidence-tenant", CUST)
        .header("x-evidence-scopes", "evidence:read:investigation_report")
        .header("x-evidence-max-sensitivity", "paths")
        .body(Body::empty())
        .expect("request");
    let response = app.clone().oneshot(request).await.expect("response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// 入站按 `srcport` 归入对端端口；时间窗是 `[since, until)` 半开区间；
/// `first_seen` / `last_seen` 反映该边实际命中的窗口。
#[tokio::test]
async fn aggregate_groups_inbound_by_src_port_and_uses_half_open_bounds() {
    let flows = Arc::new(MemoryFlowStore::new());
    let app = read_router(flows.clone());
    // 11:00:00 恰好是 since（计入）；11:10:00 恰好是 until（不计入）。
    let at_since = record(
        1_789_470_000,
        "host-1",
        "out",
        "10.0.0.1",
        "1.1.1.1",
        "50000",
    );
    let at_until = record(
        1_789_470_600,
        "host-1",
        "out",
        "10.0.0.1",
        "2.2.2.2",
        "50000",
    );
    let mut inbound = record(1_789_470_300, "host-1", "in", "3.3.3.3", "10.0.0.1", "8443");
    inbound.dstport = "50000".to_string();
    inbound.bytes = 250;
    flows
        .insert_batch(CUST, &[at_since, at_until, inbound])
        .await
        .expect("seed");

    let window = "since=2026-09-15T11:00:00Z&until=2026-09-15T11:10:00Z";
    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{window}&bucket_seconds=300"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_edges"], 2, "until 边界上的边不计入：{body}");
    let edges = body["edges"].as_array().unwrap();
    assert_eq!(edges[0]["peer_addr"], "3.3.3.3");
    assert_eq!(edges[0]["peer_port"], "8443", "入站的对端端口是 srcport");
    assert_eq!(edges[0]["bytes_in"], 250);
    assert_eq!(edges[0]["windows_in"], 1);
    assert_eq!(edges[0]["bytes_out"], 0);
    assert_eq!(edges[0]["first_seen"], "2026-09-15T11:05:00Z");
    assert_eq!(edges[0]["last_seen"], "2026-09-15T11:05:00Z");
    assert_eq!(edges[1]["peer_addr"], "1.1.1.1");
    assert_eq!(edges[1]["first_seen"], "2026-09-15T11:00:00Z");
    assert!(edges.iter().all(|edge| edge["peer_addr"] != "2.2.2.2"));

    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{window}&peer_port=8443"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_edges"], 1, "{body}");
    assert_eq!(body["edges"][0]["peer_addr"], "3.3.3.3");
}

/// 极端 `u64` 字节 / 包数不能回绕成负数，也不能被阈值误隐藏。
#[tokio::test]
async fn aggregate_saturates_extreme_byte_counts() {
    let flows = Arc::new(MemoryFlowStore::new());
    let app = read_router(flows.clone());
    let mut huge = record(
        1_789_470_120,
        "host-1",
        "out",
        "10.0.0.1",
        "1.1.1.1",
        "50000",
    );
    huge.bytes = u64::MAX;
    huge.packets = u64::MAX;
    flows.insert_batch(CUST, &[huge]).await.expect("seed");

    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}&min_bytes=1024"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["hidden_edges"], 0,
        "饱和后仍是极大值，不应被隐藏：{body}"
    );
    let edge = &body["edges"][0];
    assert_eq!(edge["bytes_out"], i64::MAX);
    assert_eq!(edge["packets_out"], i64::MAX);
}

/// 聚合 Top-N 的 `limit` 被夹到 `MAX_AGGREGATE_LIMIT`（500），并如实报 `truncated`。
#[tokio::test]
async fn aggregate_top_n_is_capped_at_the_max_limit() {
    let flows = Arc::new(MemoryFlowStore::new());
    let app = read_router(flows.clone());
    let rows: Vec<FlowRecordIn> = (0..501)
        .map(|index| {
            let mut row = record(
                1_789_470_120,
                "host-1",
                "out",
                "10.0.0.1",
                &format!("1.1.{}.{}", index / 254 + 1, index % 254 + 1),
                "50000",
            );
            row.bytes = 10_000 - index as u64;
            row
        })
        .collect();
    flows.insert_batch(CUST, &rows).await.expect("seed");

    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}&limit=100000"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["total_edges"], 501);
    assert_eq!(
        body["edges"].as_array().unwrap().len(),
        500,
        "limit 被夹到 500：{body}"
    );
    assert_eq!(body["truncated"], true);
}

// ── 内网关注会话（wist.internal_flow/v1） ────────────────────────────────────

#[allow(clippy::too_many_arguments)]
fn internal_record(
    first_seen: i64,
    host: &str,
    rule_id: &str,
    direction: &str,
    src: &str,
    srcport: &str,
    dst: &str,
    dstport: &str,
    traffic_role: &str,
    instigated_by: &str,
    initiated_direction: &str,
) -> InternalFlowRecordIn {
    InternalFlowRecordIn {
        record_schema: RECORD_SCHEMA_INTERNAL_V1.to_string(),
        source: "host_ebpf".to_string(),
        coverage: "host_partial".to_string(),
        capture: "tc_egress".to_string(),
        collector_instance_id: format!("agent-{host}"),
        host_id: host.to_string(),
        host_name: Some(format!("{host}.corp")),
        kernel: None,
        ifname: "eth0".to_string(),
        ifindex: 2,
        if_mac: None,
        local_addrs: vec!["10.118.0.14".to_string()],
        rule_id: rule_id.to_string(),
        traffic_role: traffic_role.to_string(),
        instigated_by: instigated_by.to_string(),
        initiated_direction: initiated_direction.to_string(),
        tcp_flags: Some("syn".to_string()),
        direction: direction.to_string(),
        protocol: "6".to_string(),
        srcaddr: src.to_string(),
        dstaddr: dst.to_string(),
        srcport: srcport.to_string(),
        dstport: dstport.to_string(),
        icmp_type: None,
        icmp_code: None,
        first_seen,
        last_seen: first_seen + 60,
        packets: 13,
        bytes: 1460,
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
async fn internal_flow_sessions_are_listed_with_filters_and_tenant_gate() {
    let flows = Arc::new(MemoryFlowStore::new());
    let app = read_router(flows.clone());
    let rows = vec![
        internal_record(
            1_789_470_120,
            "host-1",
            "internal-watch",
            "out",
            "10.0.0.1",
            "50000",
            "10.0.0.20",
            "22",
            "endpoint",
            "local",
            "out",
        ),
        internal_record(
            1_789_470_120,
            "host-1",
            "internal-watch",
            "in",
            "10.0.0.20",
            "22",
            "10.0.0.1",
            "50000",
            "endpoint",
            "local",
            "out",
        ),
        internal_record(
            1_789_470_240,
            "host-2",
            "admin-watch",
            "out",
            "10.0.0.2",
            "50001",
            "10.0.0.30",
            "445",
            "forwarded",
            "unknown",
            "in",
        ),
        // 时间窗外。
        internal_record(
            1_700_000_000,
            "host-1",
            "internal-watch",
            "out",
            "10.0.0.1",
            "50000",
            "10.0.0.99",
            "22",
            "endpoint",
            "local",
            "out",
        ),
    ];
    flows
        .insert_internal_batch(CUST, &rows)
        .await
        .expect("seed");

    let (status, body) = get(
        &app,
        &format!("/internal/flows/internal?{WINDOW}"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let list = body["rows"].as_array().expect("rows");
    assert_eq!(list.len(), 3, "{body}");
    let by_rule = |rule: &str, host: &str| {
        list.iter()
            .find(|row| row["rule_id"] == rule && row["host_id"] == host)
            .unwrap_or_else(|| panic!("{rule}/{host}: {body}"))
    };
    let first = by_rule("internal-watch", "host-1");
    assert_eq!(first["traffic_role"], "endpoint");
    assert_eq!(first["instigated_by"], "local");
    assert_eq!(first["initiated_direction"], "out");
    assert_eq!(first["tcp_flags"], "syn");
    assert_eq!(first["first_seen"], "2026-09-15T11:02:00Z");
    assert_eq!(first["last_seen"], "2026-09-15T11:03:00Z");
    assert_eq!(
        by_rule("admin-watch", "host-2")["traffic_role"],
        "forwarded"
    );

    let cases = [
        ("rule_id=admin-watch", 1),
        ("host_id=host-1", 2),
        ("peer=10.0.0.30", 1),
        ("direction=in", 1),
        ("port=445", 1),
        ("peer_port=22", 2),
        ("traffic_role=forwarded", 1),
        ("instigated_by=unknown", 1),
        ("initiated_direction=in", 1),
        ("initiated_direction=out", 2),
        ("protocol=17", 0),
        ("exclude=10.0.0.30", 2),
    ];
    for (filter, expected) in cases {
        let (status, body) = get(
            &app,
            &format!("/internal/flows/internal?{WINDOW}&{filter}"),
            Some(CUST),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{filter}: {body}");
        assert_eq!(
            body["rows"].as_array().unwrap().len(),
            expected,
            "{filter}: {body}"
        );
    }

    // 时间窗按重叠判断：since 落在会话中段仍应命中（last_seen >= since）。
    let since = chrono::DateTime::from_timestamp(1_789_470_150, 0)
        .expect("since")
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let (status, body) = get(
        &app,
        &format!("/internal/flows/internal?since={since}&until=2026-09-15T11:03:30Z"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rows"].as_array().unwrap().len(), 2, "{body}");

    // 分页。
    let (status, body) = get(
        &app,
        &format!("/internal/flows/internal?{WINDOW}&limit=1"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rows"].as_array().unwrap().len(), 1, "{body}");
    let cursor = body["next_cursor"].as_str().expect("cursor");
    let (status, body) = get(
        &app,
        &format!("/internal/flows/internal?{WINDOW}&limit=2&cursor={cursor}"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rows"].as_array().unwrap().len(), 2, "{body}");
    assert!(body["next_cursor"].is_null(), "{body}");

    // 租户闸：越界 404，未登记客户空结果。
    let (status, _) = get(
        &app,
        &format!("/internal/flows/internal?{WINDOW}&tenant={CUST}"),
        Some("c-002"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = get(
        &app,
        &format!("/internal/flows/internal?{WINDOW}"),
        Some("c-003"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["rows"].as_array().unwrap().is_empty());

    // 非法来源词表 → 400。
    let (status, body) = get(
        &app,
        &format!("/internal/flows/internal?{WINDOW}&traffic_role=nat"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "flow_query_invalid");
}

/// 同会话重发是覆盖（可见字段跟着变）；时间窗边界是重叠语义：
/// `last_seen == since` 命中、`first_seen == until` 不命中。
#[tokio::test]
async fn internal_flow_resend_overwrites_and_time_overlap_boundaries_hold() {
    let flows = Arc::new(MemoryFlowStore::new());
    let app = read_router(flows.clone());
    let row = internal_record(
        1_789_470_120,
        "host-1",
        "internal-watch",
        "out",
        "10.0.0.1",
        "50000",
        "10.0.0.20",
        "22",
        "endpoint",
        "local",
        "out",
    );
    let mut seeded = row.clone();
    seeded.bytes = 100;
    assert_eq!(
        flows
            .insert_internal_batch(CUST, &[seeded])
            .await
            .unwrap()
            .accepted,
        1
    );

    // 同键（first_seen 不变）重发：覆盖 bytes / last_seen，行数不增。
    let mut updated = row.clone();
    updated.bytes = 9_999;
    updated.last_seen = row.first_seen + 180;
    assert_eq!(
        flows
            .insert_internal_batch(CUST, &[updated])
            .await
            .unwrap()
            .accepted,
        0
    );
    let (status, body) = get(
        &app,
        &format!("/internal/flows/internal?{WINDOW}"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows = body["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{body}");
    assert_eq!(rows[0]["bytes"], 9_999, "{body}");
    assert_eq!(rows[0]["last_seen"], "2026-09-15T11:05:00Z", "{body}");

    let at_last_seen = chrono::DateTime::from_timestamp(row.first_seen + 180, 0)
        .expect("last")
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let (status, body) = get(
        &app,
        &format!("/internal/flows/internal?since={at_last_seen}&until=2026-09-15T11:10:00Z"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["rows"].as_array().unwrap().len(),
        1,
        "last_seen == since 命中：{body}"
    );

    let at_first_seen = chrono::DateTime::from_timestamp(row.first_seen, 0)
        .expect("first")
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let (status, body) = get(
        &app,
        &format!("/internal/flows/internal?since=2026-09-15T11:00:00Z&until={at_first_seen}"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body["rows"].as_array().unwrap().is_empty(),
        "first_seen == until 不命中：{body}"
    );
}

// ── v2 连接来源（双读 + 筛选 + 边级 initiator） ────────────────────────────────

fn v2(
    mut row: FlowRecordIn,
    role: &str,
    instigated: &str,
    initiated: &str,
    flags: Option<&str>,
) -> FlowRecordIn {
    row.record_schema = RECORD_SCHEMA_V2.to_string();
    row.traffic_role = Some(role.to_string());
    row.instigated_by = Some(instigated.to_string());
    row.initiated_direction = Some(initiated.to_string());
    row.tcp_flags = flags.map(str::to_string);
    row
}

/// v1 历史行缺来源字段 → 读侧一律 `unknown`；v2 行带字段；三个筛选参数生效。
#[tokio::test]
async fn origin_fields_are_read_back_and_filterable() {
    let flows = Arc::new(MemoryFlowStore::new());
    let app = read_router(flows.clone());

    let v1 = record(
        1_789_470_120,
        "host-1",
        "out",
        "10.0.0.1",
        "1.1.1.1",
        "50000",
    );
    let local = v2(
        record(
            1_789_470_120,
            "host-1",
            "out",
            "10.0.0.1",
            "1.1.1.2",
            "50000",
        ),
        "endpoint",
        "local",
        "out",
        Some("syn"),
    );
    let remote = v2(
        record(1_789_470_120, "host-2", "in", "2.2.2.2", "10.0.0.2", "443"),
        "endpoint",
        "remote",
        "in",
        Some("syn+ack"),
    );
    let forwarded = v2(
        record(
            1_789_470_120,
            "host-3",
            "out",
            "10.0.0.3",
            "3.3.3.3",
            "50000",
        ),
        "forwarded",
        "unknown",
        "out",
        None,
    );
    flows
        .insert_batch(CUST, &[v1, local, remote.clone(), forwarded])
        .await
        .expect("seed");

    let (status, body) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&plane=all&limit=10"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows = body["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 4, "{body}");
    let by_host = |host: &str, dst: &str| {
        rows.iter()
            .find(|row| row["host_id"] == host && row["dstaddr"] == dst)
            .unwrap_or_else(|| panic!("{host} {dst}: {body}"))
    };
    let v1_row = by_host("host-1", "1.1.1.1");
    assert_eq!(v1_row["traffic_role"], "unknown");
    assert_eq!(v1_row["instigated_by"], "unknown");
    assert_eq!(v1_row["initiated_direction"], "unknown");
    assert!(v1_row["tcp_flags"].is_null());
    let local_row = by_host("host-1", "1.1.1.2");
    assert_eq!(local_row["traffic_role"], "endpoint");
    assert_eq!(local_row["instigated_by"], "local");
    assert_eq!(local_row["initiated_direction"], "out");
    assert_eq!(local_row["tcp_flags"], "syn");
    assert_eq!(by_host("host-3", "3.3.3.3")["traffic_role"], "forwarded");

    // 筛选：forwarded 只命中 host-3。
    let (status, body) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&plane=all&traffic_role=forwarded"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rows"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["rows"][0]["host_id"], "host-3");

    // instigated_by=local：只命中 v2 的 local（v1 是 unknown，不得被当成 local）。
    let (status, body) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&plane=all&instigated_by=local"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rows"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["rows"][0]["dstaddr"], "1.1.1.2");

    // instigated_by=unknown：v1 历史行 + forwarded 都归 unknown。
    let (status, body) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&plane=all&instigated_by=unknown"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rows"].as_array().unwrap().len(), 2, "{body}");

    // initiated_direction=in：只有 host-2 的入站握手。
    let (status, body) = get(
        &app,
        &format!("/internal/flows?{WINDOW}&plane=all&initiated_direction=in"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rows"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["rows"][0]["host_id"], "host-2");

    // 闭集外的值 → 400。
    for bad in [
        "traffic_role=endpoint,forwarded",
        "instigated_by=none",
        "initiated_direction=both",
    ] {
        let (status, body) = get(
            &app,
            &format!("/internal/flows?{WINDOW}&plane=all&{bad}"),
            Some(CUST),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
        assert_eq!(body["error"]["code"], "flow_query_invalid", "{bad}: {body}");
    }
}

/// 聚合边的 `initiator` 取记录 `instigated_by` 的并集：只出现同一侧才给出该侧，
/// 两侧都出现（冲突）或全是 v1/unknown 时归 `unknown`。
#[tokio::test]
async fn aggregate_edge_initiator_uses_v2_origin_and_keeps_conflicts_unknown() {
    let flows = Arc::new(MemoryFlowStore::new());
    let app = read_router(flows.clone());

    // 同一 (host, peer, protocol, peer_port) 的两条窗口：都是 local → 边为 local。
    let local_a = v2(
        record(
            1_789_470_120,
            "host-1",
            "out",
            "10.0.0.1",
            "1.1.1.1",
            "50000",
        ),
        "endpoint",
        "local",
        "out",
        Some("syn"),
    );
    let mut local_b = local_a.clone();
    local_b.start = 1_789_470_180;
    local_b.end = 1_789_470_240;

    // 同一五元组又出现 remote（五元组复用 / 不同连接）：两侧都有 → unknown。
    let mut conflict = local_a.clone();
    conflict.dstaddr = "2.2.2.2".to_string();
    conflict.instigated_by = Some("remote".to_string());
    conflict.initiated_direction = Some("in".to_string());
    let mut conflict_b = local_a.clone();
    conflict_b.dstaddr = "2.2.2.2".to_string();
    conflict_b.start = 1_789_470_180;
    conflict_b.end = 1_789_470_240;

    // 只有 v1 历史行 → unknown。
    let mut v1 = record(
        1_789_470_120,
        "host-1",
        "out",
        "10.0.0.1",
        "3.3.3.3",
        "50000",
    );
    v1.record_schema = RECORD_SCHEMA_V1.to_string();

    flows
        .insert_batch(CUST, &[local_a, local_b, conflict, conflict_b, v1])
        .await
        .expect("seed");

    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}&bucket_seconds=300"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let edges = body["edges"].as_array().expect("edges");
    let edge = |peer: &str| {
        edges
            .iter()
            .find(|edge| edge["peer_addr"] == peer)
            .unwrap_or_else(|| panic!("{peer}: {body}"))
    };
    assert_eq!(edge("1.1.1.1")["initiator"], "local");
    assert_eq!(edge("2.2.2.2")["initiator"], "unknown");
    assert_eq!(edge("3.3.3.3")["initiator"], "unknown");

    // 筛选同样作用于聚合：只看 endpoint 时，v1 历史行被排除。
    let (status, body) = get(
        &app,
        &format!("/internal/flows/aggregate?{WINDOW}&traffic_role=endpoint"),
        Some(CUST),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let edges = body["edges"].as_array().expect("edges");
    assert!(
        edges.iter().all(|edge| edge["peer_addr"] != "3.3.3.3"),
        "v1 行不冒充 endpoint：{body}"
    );
}
