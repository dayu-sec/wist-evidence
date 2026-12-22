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

use chrono::NaiveDate;
use wist_evidence::domain::internal_flow::{
    InternalFlowQuery, InternalFlowRecordIn, RECORD_SCHEMA_INTERNAL_V1,
};
use wist_evidence::domain::{
    FlowAggregateQuery, FlowPlane, FlowQuery, FlowRecordIn, RECORD_SCHEMA_NIC_V1,
    RECORD_SCHEMA_NIC_V2, RECORD_SCHEMA_V1, RECORD_SCHEMA_V2,
};
use wist_evidence::infra::{FlowStore, FlowWriteOutcome, PgFlowStore};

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
        traffic_role: None,
        instigated_by: None,
        initiated_direction: None,
        tcp_flags: None,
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
        traffic_role: None,
        instigated_by: None,
        initiated_direction: None,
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
        traffic_role: None,
        instigated_by: None,
        initiated_direction: None,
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
        traffic_role: None,
        instigated_by: None,
        initiated_direction: None,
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

/// v2 来源字段的真机契约：两张表的列都能落/读，筛选与聚合 `initiator` 在 SQL 侧成立，
/// v1 历史行经迁移默认值归 `unknown`（不是 NULL、也不被当成 local）。
#[tokio::test]
#[ignore = "需要真 PG：设置 EVIDENCE_TEST_PG_URL"]
async fn v2_origin_columns_persist_and_filter_on_both_tables() {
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
        "c-v2-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    );

    let mut local = record(1_789_470_120, "443");
    local.record_schema = RECORD_SCHEMA_V2.to_string();
    local.traffic_role = Some("endpoint".to_string());
    local.instigated_by = Some("local".to_string());
    local.initiated_direction = Some("out".to_string());
    local.tcp_flags = Some("syn".to_string());

    let mut forwarded = record(1_789_470_120, "80");
    forwarded.record_schema = RECORD_SCHEMA_NIC_V2.to_string();
    forwarded.traffic_role = Some("forwarded".to_string());
    forwarded.instigated_by = Some("unknown".to_string());
    forwarded.initiated_direction = Some("out".to_string());

    // v1 历史行（没有来源字段）：列默认值应为 `unknown`。
    let v1 = record(1_789_470_120, "8443");

    store
        .insert_batch(&tenant, &[local, forwarded, v1])
        .await
        .expect("insert v2 + v1");

    let since = chrono::DateTime::from_timestamp(1_789_470_000, 0).expect("since");
    let until = chrono::DateTime::from_timestamp(1_789_471_000, 0).expect("until");
    let filter = |plane, role: Option<&str>, instigated: Option<&str>| FlowQuery {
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
        traffic_role: role.map(str::to_string),
        instigated_by: instigated.map(str::to_string),
        initiated_direction: None,
        plane,
    };

    let all = store
        .query(&tenant, &filter(None, None, None), 10, None)
        .await
        .expect("all");
    assert_eq!(all.len(), 3);
    let by_port = |port: &str| all.iter().find(|row| row.dstport == port).expect(port);
    assert_eq!(by_port("443").instigated_by, "local");
    assert_eq!(by_port("443").tcp_flags.as_deref(), Some("syn"));
    assert_eq!(by_port("80").traffic_role, "forwarded");
    assert!(by_port("80").tcp_flags.is_none());
    assert_eq!(by_port("8443").traffic_role, "unknown");
    assert_eq!(by_port("8443").instigated_by, "unknown");
    assert_eq!(by_port("8443").initiated_direction, "unknown");

    let forwarded_only = store
        .query(&tenant, &filter(None, Some("forwarded"), None), 10, None)
        .await
        .expect("forwarded");
    assert_eq!(forwarded_only.len(), 1);
    assert_eq!(forwarded_only[0].dstport, "80");

    let local_only = store
        .query(&tenant, &filter(None, None, Some("local")), 10, None)
        .await
        .expect("local");
    assert_eq!(local_only.len(), 1);
    assert_eq!(local_only[0].dstport, "443");

    let unknown_only = store
        .query(&tenant, &filter(None, None, Some("unknown")), 10, None)
        .await
        .expect("unknown");
    assert_eq!(unknown_only.len(), 2, "forwarded + v1 历史行归 unknown");

    let aggregate = |plane| FlowAggregateQuery {
        host_id: None,
        peer: None,
        direction: None,
        protocol: None,
        port: None,
        peer_port: None,
        since,
        until,
        exclude: Vec::new(),
        plane,
        min_bytes: 0,
        limit: 10,
        bucket_seconds: 300,
        traffic_role: None,
        instigated_by: None,
        initiated_direction: None,
    };
    let internet = store
        .aggregate(&tenant, &aggregate(FlowPlane::Internet))
        .await
        .expect("aggregate internet");
    assert_eq!(internet.edges.len(), 2);
    assert_eq!(
        internet
            .edges
            .iter()
            .find(|edge| edge.peer_port == "443")
            .expect("443 edge")
            .initiator,
        "local"
    );
    assert_eq!(
        internet
            .edges
            .iter()
            .find(|edge| edge.peer_port == "8443")
            .expect("8443 edge")
            .initiator,
        "unknown"
    );
    let full = store
        .aggregate(&tenant, &aggregate(FlowPlane::Full))
        .await
        .expect("aggregate full");
    assert_eq!(full.edges.len(), 1);
    assert_eq!(
        full.edges[0].initiator, "unknown",
        "forwarded 不得给出 local/remote"
    );
}

/// 内网关注会话表的真机契约：按 `first_seen` 建分区、重发覆盖、筛选与分页在 SQL 侧成立。
#[tokio::test]
#[ignore = "需要真 PG：设置 EVIDENCE_TEST_PG_URL"]
async fn internal_flow_sessions_partition_store_and_filter() {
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
        "c-internal-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    );

    let internal = |first_seen: i64,
                    direction: &str,
                    src: &str,
                    dst: &str,
                    role: &str,
                    instigated: &str|
     -> InternalFlowRecordIn {
        InternalFlowRecordIn {
            record_schema: RECORD_SCHEMA_INTERNAL_V1.to_string(),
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
            rule_id: "internal-watch".to_string(),
            traffic_role: role.to_string(),
            instigated_by: instigated.to_string(),
            initiated_direction: if instigated == "unknown" {
                "unknown".to_string()
            } else {
                "out".to_string()
            },
            tcp_flags: if instigated == "unknown" {
                None
            } else {
                Some("syn".to_string())
            },
            direction: direction.to_string(),
            protocol: "6".to_string(),
            srcaddr: src.to_string(),
            dstaddr: dst.to_string(),
            srcport: "50000".to_string(),
            dstport: "22".to_string(),
            icmp_type: None,
            icmp_code: None,
            first_seen,
            last_seen: first_seen + 60,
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
    };

    let local = internal(
        1_789_470_120,
        "out",
        "10.0.0.1",
        "10.0.0.20",
        "endpoint",
        "local",
    );
    let forwarded = internal(
        1_789_470_240,
        "out",
        "10.0.0.3",
        "10.0.0.30",
        "forwarded",
        "unknown",
    );
    // 另一 UTC 日：验证分区按天按需创建。
    let next_day = internal(
        1_789_556_520,
        "out",
        "10.0.0.1",
        "10.0.0.40",
        "endpoint",
        "local",
    );
    let first = store
        .insert_internal_batch(&tenant, &[local.clone(), forwarded.clone(), next_day])
        .await
        .expect("insert");
    assert_eq!(first.accepted, 3);
    assert!(first.partitions >= 2, "两天应当各建一个分区");

    // 空批直接返回，不执行空 SQL。
    let empty = store
        .insert_internal_batch(&tenant, &[])
        .await
        .expect("empty");
    assert_eq!(empty, FlowWriteOutcome::default());

    // 同键重发覆盖：bytes 饱和成 i64::MAX（不能回绕成负数），行数不增。
    let mut updated = local;
    updated.bytes = u64::MAX;
    let second = store
        .insert_internal_batch(&tenant, &[updated])
        .await
        .expect("resend");
    assert_eq!(second.accepted, 1);
    assert_eq!(second.partitions, 0, "分区已存在");

    let since = chrono::DateTime::from_timestamp(1_789_470_000, 0).expect("since");
    let until = chrono::DateTime::from_timestamp(1_789_471_000, 0).expect("until");
    let query = |rule: Option<&str>, role: Option<&str>| InternalFlowQuery {
        host_id: None,
        rule_id: rule.map(str::to_string),
        peer: None,
        direction: None,
        protocol: None,
        port: None,
        peer_port: None,
        exclude: Vec::new(),
        traffic_role: role.map(str::to_string),
        instigated_by: None,
        initiated_direction: None,
        since,
        until,
    };
    let all = store
        .query_internal(&tenant, &query(None, None), 10, None)
        .await
        .expect("query all");
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].rule_id, "internal-watch");
    assert_eq!(
        all.iter()
            .find(|row| row.traffic_role == "endpoint")
            .unwrap()
            .bytes,
        i64::MAX,
        "重发覆盖 + u64 饱和"
    );
    assert!(all[0].first_seen.timestamp() >= all[1].first_seen.timestamp());

    let forwarded_only = store
        .query_internal(&tenant, &query(None, Some("forwarded")), 10, None)
        .await
        .expect("forwarded");
    assert_eq!(forwarded_only.len(), 1);
    assert_eq!(forwarded_only[0].instigated_by, "unknown");

    let by_rule = store
        .query_internal(
            &tenant,
            &query(Some("internal-watch"), Some("endpoint")),
            10,
            None,
        )
        .await
        .expect("rule + role");
    assert_eq!(by_rule.len(), 1);
    assert_eq!(by_rule[0].instigated_by, "local");

    let by_local = store
        .query_internal(
            &tenant,
            &InternalFlowQuery {
                instigated_by: Some("local".to_string()),
                ..query(None, None)
            },
            10,
            None,
        )
        .await
        .expect("instigated_by");
    assert_eq!(by_local.len(), 1);

    // 另一天的分区也能查到（时间窗按会话重叠）。
    let next_day = store
        .query_internal(
            &tenant,
            &InternalFlowQuery {
                since: chrono::DateTime::from_timestamp(1_789_556_000, 0).expect("since"),
                until: chrono::DateTime::from_timestamp(1_789_557_000, 0).expect("until"),
                ..query(None, None)
            },
            10,
            None,
        )
        .await
        .expect("next day");
    assert_eq!(next_day.len(), 1);
    assert_eq!(next_day[0].dstaddr, "10.0.0.40");

    // 分页 + 统计计数包含会话记录。
    let page1 = store
        .query_internal(&tenant, &query(None, None), 1, None)
        .await
        .expect("page1");
    assert_eq!(page1.len(), 1);
    let page2 = store
        .query_internal(&tenant, &query(None, None), 1, Some("1"))
        .await
        .expect("page2");
    assert_eq!(page2.len(), 1);
    assert_ne!(page1[0].first_seen, page2[0].first_seen);
    let stats = store.stats(&tenant).await.expect("stats");
    assert_eq!(stats.total, 4, "两次写入各累加 accepted（3 + 1）");
}

/// 保留清理的真机契约：按 UTC 天分区名解析，删 `<= cutoff_day` 的分区、保留更晚的分区。
///
/// 用 2001 年的日期避免碰到真机上的业务分区。
#[tokio::test]
#[ignore = "需要真 PG：设置 EVIDENCE_TEST_PG_URL"]
async fn expired_flow_partitions_are_dropped_and_newer_ones_are_kept() {
    let Some(url) = database_url() else {
        eprintln!("skip: EVIDENCE_TEST_PG_URL not set");
        return;
    };
    let index = wist_evidence::infra::PgIndex::connect(&url)
        .await
        .expect("connect");
    index.migrate().await.expect("migrate");
    let pool = index.pool().clone();
    let store = PgFlowStore::from_pool(pool.clone());

    let day = |month, day| NaiveDate::from_ymd_opt(2001, month, day).expect("date");
    let ts = |date: NaiveDate| {
        date.and_hms_opt(12, 0, 0)
            .expect("time")
            .and_utc()
            .timestamp()
    };
    let old_day = day(1, 1);
    let cutoff_day = day(1, 2);
    let kept_day = day(1, 3);

    let nic_record = |start: i64| {
        let mut record = record(start, "443");
        record.record_schema = RECORD_SCHEMA_NIC_V1.to_string();
        record
    };
    store
        .insert_batch(
            "c-retention",
            &[
                record(ts(old_day), "443"),
                record(ts(cutoff_day), "443"),
                record(ts(kept_day), "443"),
                nic_record(ts(old_day)),
                nic_record(ts(cutoff_day)),
                nic_record(ts(kept_day)),
            ],
        )
        .await
        .expect("insert flows");

    let internal_record = |first_seen: i64| InternalFlowRecordIn {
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
    };
    store
        .insert_internal_batch(
            "c-retention",
            &[
                internal_record(ts(old_day)),
                internal_record(ts(cutoff_day)),
                internal_record(ts(kept_day)),
            ],
        )
        .await
        .expect("insert internal");

    let dropped = store
        .purge_expired_partitions(cutoff_day)
        .await
        .expect("purge");
    for expected in [
        "flow_window_p20010101",
        "flow_window_p20010102",
        "flow_nic_window_p20010101",
        "flow_nic_window_p20010102",
        "internal_flow_session_p20010101",
        "internal_flow_session_p20010102",
    ] {
        assert!(
            dropped.iter().any(|name| name == expected),
            "应当删除过期分区 {expected}，实际：{dropped:?}"
        );
    }
    assert_eq!(dropped.len(), 6, "只删三张表各两个过期分区：{dropped:?}");
    assert!(
        !dropped.iter().any(|name| name.contains("20010103")),
        "保留日期内的分区不能被删除：{dropped:?}"
    );

    for table in [
        "flow_window_p20010101",
        "flow_window_p20010102",
        "flow_nic_window_p20010101",
        "flow_nic_window_p20010102",
        "internal_flow_session_p20010101",
        "internal_flow_session_p20010102",
    ] {
        let kept: Option<String> = sqlx::query_scalar("select to_regclass($1)::text")
            .bind(table)
            .fetch_one(&pool)
            .await
            .expect("check dropped partition");
        assert!(kept.is_none(), "过期分区 {table} 应当被删除");
    }
    for (table, expected) in [
        ("flow_window_p20010103", 1_i64),
        ("flow_nic_window_p20010103", 1_i64),
        ("internal_flow_session_p20010103", 1_i64),
    ] {
        let kept: Option<String> = sqlx::query_scalar("select to_regclass($1)::text")
            .bind(table)
            .fetch_one(&pool)
            .await
            .expect("check kept partition");
        assert!(kept.is_some(), "{table} 应当保留");
        let count: i64 =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("select count(*) from {table}")))
                .fetch_one(&pool)
                .await
                .expect("count kept partition");
        assert_eq!(count, expected, "{table} 应保留 {expected} 行");
    }

    // 删除后进程内的 known_partitions 缓存必须同步清理：延迟到达的同日数据能重建分区。
    store
        .insert_batch("c-retention", &[record(ts(old_day), "443")])
        .await
        .expect("re-insert old day should recreate partition");
    let recreated: Option<String> =
        sqlx::query_scalar("select to_regclass('flow_window_p20010101')::text")
            .fetch_one(&pool)
            .await
            .expect("check recreated partition");
    assert!(recreated.is_some(), "删除后再次写入同一天应重建分区");

    // 重复执行幂等；重建的分区仍会被下一轮清理。
    let again = store
        .purge_expired_partitions(cutoff_day)
        .await
        .expect("purge again");
    assert_eq!(
        again,
        vec!["flow_window_p20010101".to_string()],
        "重复执行只删重建出来的过期分区"
    );
    let none = store
        .purge_expired_partitions(day(1, 1))
        .await
        .expect("purge with earlier cutoff");
    assert!(none.is_empty(), "没有过期分区时不应删除任何东西：{none:?}");
    for table in [
        "flow_window_p20010103",
        "flow_nic_window_p20010103",
        "internal_flow_session_p20010103",
    ] {
        let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "drop table if exists \"{table}\""
        )))
        .execute(&pool)
        .await;
    }
}
