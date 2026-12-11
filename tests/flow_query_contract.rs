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
    FlowQuery, FlowRecordIn, RECORD_SCHEMA_NIC_V1, RECORD_SCHEMA_V1,
};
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
/// 一次 `count(*)` 对齐基线后走进程内计数（见 `FlowStore::stats`）：这里验形状、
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
