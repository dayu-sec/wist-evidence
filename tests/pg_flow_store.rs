//! `PgFlowStore` 的真机契约：**分区按需创建** + **ON CONFLICT 覆盖**。
//!
//! 为什么单独一条（默认 ignore）：它要一个真 PG。SQL 里有两处只有 PG 才能回答的问题：
//!
//! 1. 分区父表上的 `unique` 约束必须包含分区键（`window_start`）——写错了
//!    PG 会直接拒绝 `create table`；
//! 2. `on conflict (...) do update` 在**分区表**上是否按分区路由到正确的行。
//!
//! 跑法（`EVIDENCE_TEST_PG_URL` 指向一个**可清空的库**）：
//!
//! ```bash
//! docker run --rm -d --name flow-pg -e POSTGRES_PASSWORD=pg -e POSTGRES_DB=flowtest -p 55439:5432 postgres:16
//! EVIDENCE_TEST_PG_URL=postgres://postgres:pg@127.0.0.1:55439/flowtest \
//!   cargo test --features pg --test pg_flow_store -- --ignored --nocapture
//! ```

#![cfg(feature = "pg")]

use wist_evidence::domain::{
    FlowAggregateQuery, FlowPlane, FlowQuery, FlowRecordIn, RECORD_SCHEMA_NIC_V1, RECORD_SCHEMA_V1,
};
use wist_evidence::infra::{FlowStore, PgFlowStore};

fn database_url() -> Option<String> {
    std::env::var("EVIDENCE_TEST_PG_URL").ok()
}

fn record(start: i64, dst_port: &str) -> FlowRecordIn {
    FlowRecordIn {
        record_schema: RECORD_SCHEMA_V1.to_string(),
        source: "host_ebpf".to_string(),
        coverage: "host_partial".to_string(),
        capture: "tc_egress".to_string(),
        collector_instance_id: "agent-host-1".to_string(),
        host_id: "host-1".to_string(),
        host_name: Some("vm-web-01".to_string()),
        kernel: Some("6.8.0".to_string()),
        ifname: "eth0".to_string(),
        ifindex: 2,
        if_mac: None,
        local_addrs: vec!["10.118.0.14".to_string()],
        direction: "out".to_string(),
        protocol: "6".to_string(),
        srcaddr: "10.118.0.14".to_string(),
        dstaddr: "1.1.1.1".to_string(),
        srcport: "50000".to_string(),
        dstport: dst_port.to_string(),
        icmp_type: None,
        icmp_code: None,
        start,
        end: start + 60,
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
    }
}

#[tokio::test]
#[ignore = "需要真 PG：设置 EVIDENCE_TEST_PG_URL"]
async fn partitions_are_created_on_demand_and_resends_overwrite() {
    let Some(url) = database_url() else {
        eprintln!("skip: EVIDENCE_TEST_PG_URL not set");
        return;
    };

    // 用真实的迁移建表（与部署同一条路径）。
    let index = wist_evidence::infra::PgIndex::connect(&url)
        .await
        .expect("connect");
    index.migrate().await.expect("migrate");
    let store = PgFlowStore::from_pool(index.pool().clone());

    // 两个不同的 UTC 日：第一次写要各建一个分区。
    let batch = vec![
        record(1_789_470_120, "443"), // 2026-09-15T11:02:00Z
        record(1_789_556_520, "80"),  // 次日（另一个 UTC 日）
    ];
    let first = store
        .insert_batch("c-001", &batch)
        .await
        .expect("first write");
    assert_eq!(first.accepted, 2);
    assert!(first.partitions >= 1, "首次写入应当创建分区");

    // 同键重发：不新增行（覆盖）。
    let second = store
        .insert_batch("c-001", &batch)
        .await
        .expect("second write");
    assert_eq!(second.accepted, 2);
    assert_eq!(second.partitions, 0, "分区已存在，不应再建");

    // 覆盖语义：同一窗口改大 `bytes`，行数不变、值被替换。
    let mut updated = batch.clone();
    updated[0].bytes = 9_999;
    store
        .insert_batch("c-001", &updated)
        .await
        .expect("third write");

    // 另一租户同一份记录：必须能写进去（唯一键含 tenant）。
    store
        .insert_batch("c-002", &batch)
        .await
        .expect("other tenant");
}

/// `/internal/flows/stats` 的基线：写入路径累加到 `flow_ingest_state`，读取按主键 O(1)。
///
/// 这条真机测试同时验证迁移 `0006` 建表与写入/读取口径一致（两个平面都累加）。
#[tokio::test]
#[ignore = "需要真 PG：设置 EVIDENCE_TEST_PG_URL"]
async fn flow_stats_are_persisted_without_scanning_partitions() {
    let Some(url) = database_url() else {
        eprintln!("skip: EVIDENCE_TEST_PG_URL not set");
        return;
    };

    let index = wist_evidence::infra::PgIndex::connect(&url)
        .await
        .expect("connect");
    index.migrate().await.expect("migrate");
    let store = PgFlowStore::from_pool(index.pool().clone());
    let tenant = format!(
        "c-stats-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    );

    let empty = store.stats(&tenant).await.expect("empty stats");
    assert_eq!(empty.total, 0);
    assert!(empty.last_at_ms.is_none());

    let internet = vec![record(1_789_470_120, "443"), record(1_789_470_180, "80")];
    store
        .insert_batch(&tenant, &internet)
        .await
        .expect("internet insert");
    let stats = store.stats(&tenant).await.expect("stats after internet");
    assert_eq!(stats.total, 2);
    assert!(stats.last_at_ms.is_some());

    let mut overlay = record(1_789_470_240, "443");
    overlay.record_schema = RECORD_SCHEMA_NIC_V1.to_string();
    store
        .insert_batch(&tenant, &[overlay])
        .await
        .expect("nic insert");
    let stats = store.stats(&tenant).await.expect("stats after nic");
    assert_eq!(stats.total, 3, "两个面都累加到同一租户计数");
}

/// 两个面在**同一窗口、同一五元组**上必须各存一行（唯一键含 `plane`）。
///
/// 只有真 PG 能回答：内联唯一约束的键集、`on conflict` 在分区表上的路由、
/// 以及新列（`plane`）在旧分区上的默认值。
#[tokio::test]
#[ignore = "需要真 PG：设置 EVIDENCE_TEST_PG_URL"]
async fn the_two_planes_coexist_on_the_same_window() {
    let Some(url) = database_url() else {
        eprintln!("skip: EVIDENCE_TEST_PG_URL not set");
        return;
    };
    let index = wist_evidence::infra::PgIndex::connect(&url)
        .await
        .expect("connect");
    index.migrate().await.expect("migrate");
    let store = PgFlowStore::from_pool(index.pool().clone());

    let internet = record(1_789_470_120, "443");
    let mut overlay = internet.clone();
    overlay.record_schema = RECORD_SCHEMA_NIC_V1.to_string();

    // 两面各写一次，再把公网面重发一次（覆盖，不新增）。
    store
        .insert_batch("c-001", std::slice::from_ref(&internet))
        .await
        .expect("internet");
    store
        .insert_batch("c-001", &[overlay])
        .await
        .expect("overlay");
    store
        .insert_batch("c-001", &[internet])
        .await
        .expect("resend");

    let since = chrono::DateTime::from_timestamp(1_789_470_000, 0).expect("since");
    let until = chrono::DateTime::from_timestamp(1_789_471_000, 0).expect("until");
    let filter = |plane| FlowQuery {
        host_id: None,
        peer: None,
        direction: None,
        protocol: None,
        since,
        until,
        exclude: Vec::new(),
        bytes_gt: None,
        port: None,
        peer_port: None,
        plane,
    };

    let all = store
        .query("c-001", &filter(None), 10, None)
        .await
        .expect("all planes");
    assert_eq!(all.len(), 2, "两个面各一行（重发不新增）");

    let internet_rows = store
        .query("c-001", &filter(Some(FlowPlane::Internet)), 10, None)
        .await
        .expect("internet");
    assert_eq!(internet_rows.len(), 1);
    assert_eq!(internet_rows[0].plane, "internet");

    let full_rows = store
        .query("c-001", &filter(Some(FlowPlane::Full)), 10, None)
        .await
        .expect("full");
    assert_eq!(full_rows.len(), 1);
    assert_eq!(full_rows[0].plane, "full");
}

/// 读路径的真机契约：`order by` 跨分区、可选筛选绑定、peers 的 `filter (...)` 聚合。
///
/// 这三件在内存实现里验不到：分区裁剪、`count(*) filter` 的结果类型（`bigint`
/// vs `numeric`）、以及 `coalesce(sum(...), 0)::bigint` 的解码，只有 PG 能回答。
#[tokio::test]
#[ignore = "需要真 PG：设置 EVIDENCE_TEST_PG_URL"]
async fn queries_and_peer_rollups_work_across_partitions() {
    let Some(url) = database_url() else {
        eprintln!("skip: EVIDENCE_TEST_PG_URL not set");
        return;
    };

    let index = wist_evidence::infra::PgIndex::connect(&url)
        .await
        .expect("connect");
    index.migrate().await.expect("migrate");
    let store = PgFlowStore::from_pool(index.pool().clone());

    const TENANT: &str = "c-query";
    let mut early = record(1_789_470_120, "443"); // 2026-09-15T11:02:00Z
    early.host_id = "host-a".to_string();
    early.bytes = 100;
    let mut late = record(1_789_470_180, "443"); // 同一主机、下一个窗口
    late.host_id = "host-a".to_string();
    let mut inbound = record(1_789_470_240, "8443");
    inbound.host_id = "host-b".to_string();
    inbound.direction = "in".to_string();
    inbound.srcaddr = "1.1.1.1".to_string();
    inbound.srcport = "443".to_string();
    inbound.dstaddr = "10.118.0.25".to_string();
    inbound.dstport = "8443".to_string();
    store
        .insert_batch(TENANT, &[early, late, inbound])
        .await
        .expect("seed");

    let since = chrono::DateTime::from_timestamp(1_789_470_000, 0).expect("since");
    let until = chrono::DateTime::from_timestamp(1_789_471_000, 0).expect("until");
    let all = wist_evidence::domain::FlowQuery {
        host_id: None,
        peer: None,
        direction: None,
        protocol: None,
        since,
        until,
        exclude: Vec::new(),
        bytes_gt: None,
        port: None,
        peer_port: None,
        plane: None,
    };
    let rows = store.query(TENANT, &all, 10, None).await.expect("query");
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].host_id, "host-b", "按窗口起点倒序");
    assert_eq!(rows[0].window_start.timestamp(), 1_789_470_240);

    // 排除：源或宿命中任一地址的行不返回。
    let exclude_dst = wist_evidence::domain::FlowQuery {
        exclude: vec!["10.118.0.25".to_string()],
        ..all.clone()
    };
    let rows = store
        .query(TENANT, &exclude_dst, 10, None)
        .await
        .expect("query exclude dst");
    assert_eq!(rows.len(), 2, "宿命中排除地址的行不返回");
    assert!(rows.iter().all(|row| row.dstaddr != "10.118.0.25"));

    let exclude_either = wist_evidence::domain::FlowQuery {
        exclude: vec!["1.1.1.1".to_string()],
        ..all.clone()
    };
    let rows = store
        .query(TENANT, &exclude_either, 10, None)
        .await
        .expect("query exclude either side");
    assert!(rows.is_empty(), "源或宿命中都排除");

    // 字节下限：只留 `bytes > 阈值` 的行（early 是 100 字节）。
    let bytes_gt = wist_evidence::domain::FlowQuery {
        bytes_gt: Some(200),
        ..all.clone()
    };
    let rows = store
        .query(TENANT, &bytes_gt, 10, None)
        .await
        .expect("query bytes_gt");
    assert_eq!(rows.len(), 2, "小流量窗口被滤掉");
    assert!(rows.iter().all(|row| row.bytes > 200));

    // 可选筛选：`host_id` + `direction`，同一条静态语句里的两个 null 守卫。
    let host_only = wist_evidence::domain::FlowQuery {
        host_id: Some("host-a".to_string()),
        direction: Some("out".to_string()),
        ..all.clone()
    };
    let rows = store
        .query(TENANT, &host_only, 10, None)
        .await
        .expect("host");
    assert_eq!(rows.len(), 2);

    // 翻页：offset 走 cursor（与索引列表同口径）。
    let page = store.query(TENANT, &all, 2, None).await.expect("p1");
    assert_eq!(page.len(), 2);
    let page2 = store.query(TENANT, &all, 2, Some("2")).await.expect("p2");
    assert_eq!(page2.len(), 1);
    assert_eq!(page2[0].host_id, "host-a");
    assert_eq!(page2[0].window_start.timestamp(), 1_789_470_120);

    // peers：1.1.1.1 对 host-a 是宿（出站两条）、对 host-b 是源（入站一条）。
    let hosts = store
        .peers(
            TENANT,
            wist_evidence::domain::FlowPlane::Internet,
            "1.1.1.1",
            since,
            until,
            10,
        )
        .await
        .expect("peers");
    assert_eq!(hosts.len(), 2);
    assert_eq!(hosts[0].host_id, "host-a", "按字节总和倒序");
    assert_eq!(hosts[0].flows_out, 2);
    assert!(hosts[0].bytes_out > 0);
    assert_eq!(hosts[0].flows_in, 0);
    assert_eq!(hosts[1].host_id, "host-b");
    assert_eq!(hosts[1].flows_in, 1);
    assert_eq!(hosts[1].flows_out, 0);
}

/// 聚合查询的真机契约：`filter (where …)`、时间桶取整、`count(distinct …)` 与覆盖计数。
#[tokio::test]
#[ignore = "需要真 PG：设置 EVIDENCE_TEST_PG_URL"]
async fn aggregate_edges_and_buckets_work_across_partitions() {
    let Some(url) = database_url() else {
        eprintln!("skip: EVIDENCE_TEST_PG_URL not set");
        return;
    };

    let index = wist_evidence::infra::PgIndex::connect(&url)
        .await
        .expect("connect");
    index.migrate().await.expect("migrate");
    let store = PgFlowStore::from_pool(index.pool().clone());

    const TENANT: &str = "c-agg";
    let mut early = record(1_789_470_120, "443");
    early.bytes = 100;
    let mut late = record(1_789_470_180, "443");
    late.bytes = 200;
    let mut inbound = record(1_789_470_240, "8443");
    inbound.host_id = "host-2".to_string();
    inbound.host_name = Some("vm-db-01".to_string());
    inbound.direction = "in".to_string();
    inbound.srcaddr = "1.1.1.1".to_string();
    inbound.srcport = "443".to_string();
    inbound.dstaddr = "10.118.0.25".to_string();
    inbound.dstport = "8443".to_string();
    inbound.bytes = 150;
    inbound.truncated = true;
    inbound.partial = Some(true);
    inbound.partial_reason = Some("started_mid_window".to_string());
    let mut small = record(1_789_470_300, "80");
    small.bytes = 10;
    store
        .insert_batch(TENANT, &[early, late, inbound, small])
        .await
        .expect("seed");

    let since = chrono::DateTime::from_timestamp(1_789_470_000, 0).expect("since");
    let until = chrono::DateTime::from_timestamp(1_789_471_000, 0).expect("until");
    let query = FlowAggregateQuery {
        host_id: None,
        peer: None,
        direction: None,
        protocol: None,
        port: None,
        peer_port: None,
        since,
        until,
        exclude: Vec::new(),
        plane: FlowPlane::Internet,
        min_bytes: 100,
        limit: 10,
        bucket_seconds: 300,
    };
    let page = store.aggregate(TENANT, &query).await.expect("aggregate");
    assert_eq!(page.plane, "internet");
    assert_eq!(page.total_edges, 3, "443 / 80 / 入站三条分组");
    assert_eq!(page.hidden_edges, 1, "80 端口只有 10 字节，被阈值隐藏");
    assert!(!page.truncated);
    assert_eq!(page.edges.len(), 2);
    assert_eq!(page.edges[0].host_id, "host-1");
    assert_eq!(page.edges[0].peer_addr, "1.1.1.1");
    assert_eq!(page.edges[0].protocol, "6");
    assert_eq!(page.edges[0].peer_port, "443");
    assert_eq!(page.edges[0].bytes_out, 300);
    assert_eq!(page.edges[0].bytes_in, 0);
    assert_eq!(page.edges[0].windows_out, 2);
    assert_eq!(page.edges[0].initiator, "unknown");
    assert_eq!(page.edges[1].host_id, "host-2");
    assert_eq!(page.edges[1].peer_port, "443", "入站的对端端口是 srcport");
    assert_eq!(page.edges[1].bytes_in, 150);
    assert_eq!(page.edges[1].windows_in, 1);

    assert_eq!(
        page.buckets.len(),
        2,
        "前三条在 11:00 桶，小流量那条在 11:05 桶"
    );
    assert_eq!(page.buckets[0].start.timestamp(), 1_789_470_000);
    assert_eq!(page.buckets[0].bytes_out, 300);
    assert_eq!(page.buckets[0].bytes_in, 150);
    assert_eq!(page.buckets[0].windows, 3);
    assert_eq!(page.buckets[0].peers, 1, "同一对端只算一次");
    assert_eq!(page.buckets[1].start.timestamp(), 1_789_470_300);
    assert_eq!(page.buckets[1].bytes_out, 10);
    assert_eq!(page.buckets[1].windows, 1);

    assert_eq!(page.coverage.truncated_windows, 1);
    assert_eq!(page.coverage.partial_windows, 1);

    // 端口筛选与 Top-N 截断：同一套参数在 PG 语句里也要生效。
    let by_port = FlowAggregateQuery {
        port: Some("8443".to_string()),
        ..query.clone()
    };
    let page = store.aggregate(TENANT, &by_port).await.expect("by port");
    assert_eq!(page.total_edges, 1, "只有入站的 8443 端口命中");
    assert_eq!(page.edges.len(), 1);
    assert_eq!(page.edges[0].host_id, "host-2");

    let by_peer_port = FlowAggregateQuery {
        peer_port: Some("443".to_string()),
        ..query.clone()
    };
    let page = store
        .aggregate(TENANT, &by_peer_port)
        .await
        .expect("by peer port");
    assert_eq!(page.total_edges, 2, "出站 dstport=443 与入站 srcport=443");

    let limited = FlowAggregateQuery {
        limit: 1,
        ..query.clone()
    };
    let page = store.aggregate(TENANT, &limited).await.expect("limited");
    assert_eq!(page.edges.len(), 1);
    assert!(page.truncated, "达到阈值的边多于 limit");

    // 同一批数据在另一个面上没有记录：单面隔离。
    let full = FlowAggregateQuery {
        plane: FlowPlane::Full,
        ..query
    };
    let page = store
        .aggregate(TENANT, &full)
        .await
        .expect("aggregate full");
    assert_eq!(page.total_edges, 0);
    assert!(page.edges.is_empty());
    assert!(page.buckets.is_empty());
}
