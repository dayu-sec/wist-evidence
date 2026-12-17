//! 写与读的用例层：所有"该不该写 / 该不该给"的判断都在这里，HTTP 层只做搬运。
//!
//! 与设计稿的对应关系：
//! - §6.2 顺序与幂等 —— [`EvidenceService::write_simple`]
//! - §7.2 授权模型 —— [`EvidenceService::metadata`] / [`EvidenceService::presign`]
//! - §5.2 对象元数据 —— 写入时一次性带齐七个自描述字段

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::domain::Artifact;
use crate::domain::artifact::{Durability, new_artifact_id, object_key};
use crate::domain::flow::{
    FlowAggregatePage, FlowAggregateQuery, FlowCoverage, FlowPage, FlowPeerRow, FlowPlane,
    FlowQuery, MAX_AGGREGATE_LIMIT,
};
use crate::domain::internal_flow::{InternalFlowPage, InternalFlowQuery};
use crate::domain::kind::{Kind, RetentionClass, Sensitivity, Verdict};
use crate::infra::{Backends, FlowStoreStats, IndexError, ListFilter, ObjectMeta, StoreError};

/// 短签名有效期上限（D8）：预签名 URL 是 bearer token，必须短命 + 单对象。
pub const MAX_PRESIGN_TTL: Duration = Duration::from_secs(60);

/// 一次列表最多返回多少行（避免把浏览器/索引拖死）。
pub const MAX_LIST_LIMIT: usize = 200;

/// 写探针的保留标记：探针产物的 `subject_id` 固定是这个值，每日清理按它筛。
pub const PROBE_SUBJECT: &str = "_probe";

/// 写探针的现状：给 `/healthz` 看，也让星象台的「接口可用性」页能区分
/// 「端口通」与「真的写了一笔」。
#[derive(Debug, Clone, Default, Serialize)]
pub struct ProbeStatus {
    /// 上一次探针是否成功；服务刚起、还没探过时是 `null`。
    pub last_ok: Option<bool>,
    /// 上一次探针时间（UTC，RFC3339 / 毫秒时间戳两种都给：前者给人看，后者给前端算年龄）。
    pub last_at: Option<DateTime<Utc>>,
    pub last_at_ms: Option<u64>,
    pub last_latency_ms: Option<u64>,
    /// 连续失败次数（成功即归零）。
    pub consecutive_failures: u32,
    /// 累计清除了多少条过期探针。
    pub purged_total: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WriteOutcome {
    pub artifact_id: String,
    pub durability: Durability,
    /// 重投：同键同 `sha256`，没有产生任何副作用。
    pub duplicate: bool,
    /// 同键不同正文：这一行已被新内容替换（旧对象保留待清）。
    pub superseded: bool,
}

#[derive(Debug)]
pub enum WriteError {
    /// 请求本身不合法（400）。
    BadRequest(&'static str),
    /// `kind` 在词表里，但本次部署不允许（403）。
    KindNotAllowed(&'static str),
    /// 正文超过上限（413）。
    TooLarge,
    /// 该客户没有在本站点登记 `[[storage.cell]]`（400）：不是临时故障，重试无用。
    CustomerNotRegistered(String),
    /// 后端失败（5xx）。
    Backend(String),
}

#[derive(Debug)]
pub enum ReadError {
    /// 未知 id、跨租户、无权限、已过期 —— 一律 404，不泄露"存在但不能看"。
    NotFound,
    /// 调用方没有读权限（也是 404，见 §7.2）。
    Forbidden,
    /// 后端失败（5xx）。
    Backend(String),
    /// 当前对象存储实现不支持这个动作（例如本地目录存储没有预签名）。
    Unsupported(String),
}

/// 读调用方。P0 由内网 TLS 终结层注入请求头；CA-I 落地后改成证书 claim（§9.5 / §19-10）。
#[derive(Debug, Clone)]
pub struct ReadPrincipal {
    pub tenant_ids: Vec<String>,
    pub scopes: Vec<String>,
    pub max_sensitivity: Sensitivity,
}

impl ReadPrincipal {
    pub fn has_scope(&self, kind: Kind) -> bool {
        self.scopes.iter().any(|scope| {
            scope == "evidence:read"
                || scope == "evidence:admin"
                || scope == &format!("evidence:read:{}", kind.as_str())
        })
    }

    /// 流量元数据不是一种 `Kind`：只给**宽读权限**（`evidence:read` / `evidence:admin`）。
    ///
    /// 按类型细分的 scope（`evidence:read:investigation_report`）不隐含流量可见性 ——
    /// 对端 IP / 端口的画像比单类证据更敏感，不能靠一个类型级 scope 顺手拿到。
    pub fn can_read_flows(&self) -> bool {
        self.scopes
            .iter()
            .any(|scope| scope == "evidence:read" || scope == "evidence:admin")
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PresignOutcome {
    pub artifact_id: String,
    pub url: String,
    pub expires_in_seconds: u64,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListPage {
    pub artifacts: Vec<Artifact>,
    pub next_cursor: Option<String>,
}

#[derive(Clone)]
pub struct EvidenceService {
    /// 客户 → 后端的路由表；每个客户都必须登记，未登记写 4xx / 读 404。
    backends: Arc<Backends>,
    allowed_kinds: Vec<Kind>,
    max_body_bytes: usize,
    /// `Some` = 写探针已启用（由启动流程调 `enable_probe`）；`None` = 没开。
    probe: Option<Arc<RwLock<ProbeStatus>>>,
    /// 看板用的写入计数（累计 + 最后一次），读取是 O(1)。
    ingest: Arc<IngestCounter>,
}

/// 一个租户的写入计数。
#[derive(Debug, Default)]
struct TenantIngest {
    total: AtomicU64,
    last_at_ms: AtomicI64,
    /// 基线是否已经用库里的一行数对齐过（见 `ingest_totals`）。
    seeded: AtomicBool,
}

/// 进程内的写入计数：看板要「累计写入条数 + 最后一次写入时间」。
///
/// 为什么不在每次请求里 `count(*)`：那张表一直在长，秒级轮询会变成反复扫表。
/// 这里写成功就 +1，读只读两个原子量；进程重启后第一次读会用一次 `count(*)` 重新对齐基线。
#[derive(Debug, Default)]
pub struct IngestCounter {
    per_tenant: Mutex<HashMap<String, Arc<TenantIngest>>>,
}

impl IngestCounter {
    fn tenant(&self, tenant_id: &str) -> Arc<TenantIngest> {
        let mut guard = self.per_tenant.lock().expect("ingest counter poisoned");
        guard
            .entry(tenant_id.to_string())
            .or_insert_with(|| Arc::new(TenantIngest::default()))
            .clone()
    }

    /// 写成功一次就记一次（重投不计：它什么都没写）。
    fn record(&self, tenant_id: &str, at: DateTime<Utc>) {
        self.record_many(tenant_id, 1, at);
    }

    /// 批量写成功一次记一批（流记录一批多行）。`count == 0` 不计。
    fn record_many(&self, tenant_id: &str, count: u64, at: DateTime<Utc>) {
        if count == 0 {
            return;
        }
        let tenant = self.tenant(tenant_id);
        tenant.total.fetch_add(count, Ordering::Relaxed);
        let at_ms = at.timestamp_millis();
        tenant.last_at_ms.fetch_max(at_ms, Ordering::Relaxed);
    }

    /// 用库里已有的一行数做基线（只在每个租户的第一次读取时做一次）。
    ///
    /// 基线取 `max(当前计数, 库里行数)`：计数器和 count 之间有一个极小的时间窗，
    /// 取大值就不会把已经计过的写又抹掉。
    fn seed(&self, tenant_id: &str, total: u64, last_at_ms: Option<i64>) {
        let tenant = self.tenant(tenant_id);
        tenant.total.fetch_max(total, Ordering::Relaxed);
        if let Some(at_ms) = last_at_ms {
            tenant.last_at_ms.fetch_max(at_ms, Ordering::Relaxed);
        }
        tenant.seeded.store(true, Ordering::Relaxed);
    }

    fn is_seeded(&self, tenant_id: &str) -> bool {
        self.tenant(tenant_id).seeded.load(Ordering::Relaxed)
    }

    fn snapshot(&self, tenant_id: &str) -> (u64, Option<i64>) {
        let tenant = self.tenant(tenant_id);
        let total = tenant.total.load(Ordering::Relaxed);
        let last = tenant.last_at_ms.load(Ordering::Relaxed);
        (total, (last > 0).then_some(last))
    }
}

/// 看板的「累计写入条数 + 最后一次写入时间」。
#[derive(Debug, Clone, Copy, Serialize)]
pub struct IngestTotals {
    pub total: u64,
    pub last_at_ms: Option<i64>,
}

/// **三字段形状**的写入请求：`cust_id` / `cmd_id` / `content`（`subject` 可选）。
///
/// `kind` / `schema_id` / `sensitivity` 由调用层（HTTP 层）按部署配置填好 ——
/// 数据面只负责说清「谁的、哪次动作、产物是什么」。
#[derive(Debug, Clone)]
pub struct SimpleWrite {
    pub customer_id: String,
    pub command_id: String,
    /// 主体标识：默认就是 `cust_id`，探针用保留值 `_probe`。
    pub subject_id: String,
    pub subject_type: &'static str,
    pub kind: Kind,
    pub schema_id: String,
    pub sensitivity: Sensitivity,
    /// 证据正文（原样字节的 UTF-8 文本）。
    pub content: String,
}

/// 归一化后的写请求：校验与提交都只看这一份。
struct PreparedWrite {
    /// 客户就是租户：它同时是对象键第一段和索引分区键。
    customer_id: String,
    command_id: Option<String>,
    subject_id: String,
    subject_type: &'static str,
    kind: Kind,
    subtype: Option<String>,
    schema_id: String,
    sensitivity: Sensitivity,
    verdict: Verdict,
    marker_ids: Vec<String>,
    source_ref: Option<String>,
    content: String,
    durability: Durability,
    gateway_id: Option<String>,
    reported_at: DateTime<Utc>,
}

/// 对端反查的入参。
///
/// 单独一个结构体而不是继续加形参：再添一个参数就会超过 clippy 的 7 个上限，
/// 而这些值在调用点总是一起出现（平面 + 地址 + 窗口 + 条数）。
pub struct FlowPeerQuery<'a> {
    /// 只看哪个面：两个面在同一个对端上可能有逐字相同的窗口，**不得相加**。
    pub plane: FlowPlane,
    pub addr: &'a str,
    pub since: DateTime<Utc>,
    pub until: DateTime<Utc>,
    pub limit: usize,
}

impl EvidenceService {
    /// 多后端构造：客户 → 独立 PG / 对象目录（多客户 data-field）。
    pub fn with_backends(
        backends: Arc<Backends>,
        allowed_kinds: Vec<Kind>,
        max_body_bytes: usize,
    ) -> Self {
        Self {
            backends,
            allowed_kinds,
            max_body_bytes,
            probe: None,
            ingest: Arc::new(IngestCounter::default()),
        }
    }

    /// 路由表自述（给 `/healthz` 与启动日志用）。
    pub fn backends(&self) -> &Backends {
        &self.backends
    }

    /// 打开写探针的状态位。幂等；没打开的部署 `/healthz` 不会报 probe 块。
    pub fn enable_probe(&mut self) {
        self.probe = Some(Arc::new(RwLock::new(ProbeStatus::default())));
    }

    /// 读探针现状；没启用时返回 `None`。
    pub fn probe_status(&self) -> Option<ProbeStatus> {
        self.probe
            .as_ref()
            .map(|probe| probe.read().expect("probe status poisoned").clone())
    }

    /// **三字段写入**：`cust_id` / `cmd_id` / `content`（其余维度由调用层按部署配置填好）。
    ///
    /// 数据面只需要说清三件事：谁的、哪次动作、产物是什么。`kind` / `schema_id` /
    /// `sensitivity` 这些"我们自己的口径"不该让每个接入方都学一遍。
    pub async fn write_simple(&self, request: SimpleWrite) -> Result<WriteOutcome, WriteError> {
        if !self.allowed_kinds.contains(&request.kind) {
            return Err(WriteError::KindNotAllowed(request.kind.as_str()));
        }
        let prepared = PreparedWrite {
            customer_id: request.customer_id,
            command_id: Some(request.command_id),
            subject_id: request.subject_id,
            subject_type: request.subject_type,
            kind: request.kind,
            subtype: None,
            schema_id: request.schema_id,
            sensitivity: request.sensitivity,
            verdict: Verdict::Unknown,
            marker_ids: Vec::new(),
            source_ref: None,
            content: request.content,
            durability: Durability::BestEffort,
            gateway_id: None,
            reported_at: Utc::now(),
        };
        self.commit(prepared).await
    }

    /// 提交路径：校验 → 去重 → 对象 → 索引。
    async fn commit(&self, w: PreparedWrite) -> Result<WriteOutcome, WriteError> {
        if w.content.len() > self.max_body_bytes {
            return Err(WriteError::TooLarge);
        }
        if !crate::domain::artifact::is_safe_segment(&w.subject_id) {
            return Err(WriteError::BadRequest("evidence_subject_invalid"));
        }
        // 客户就是租户：它既是对象键的第一段，也是索引分区键。
        if !crate::domain::artifact::is_safe_segment(&w.customer_id) {
            return Err(WriteError::BadRequest("evidence_customer_invalid"));
        }

        let retention_class = RetentionClass::resolve(w.kind, w.sensitivity)
            .ok_or(WriteError::BadRequest("evidence_retention_undefined"))?;

        // **分流点**：写请求里的 `cust_id` 就是客户，它决定这条记录落哪个后端。
        // 未登记的客户没有落点，直接 4xx —— 不能落 fallback，否则数据会静静地进错库。
        let backend = self
            .backends
            .for_tenant(&w.customer_id)
            .ok_or_else(|| WriteError::CustomerNotRegistered(w.customer_id.clone()))?;

        let sha256 = sha256_hex(w.content.as_bytes());

        let existing = match w.command_id.as_deref() {
            Some(key) => backend
                .index
                .find_by_dedupe(&w.customer_id, w.kind, &w.subject_id, key)
                .await
                .map_err(index_error)?,
            None => None,
        };

        // 同键同 sha256 = 重投：不写对象、不改行（sink 会重试，这条路必须便宜）。
        if let Some(existing) = &existing
            && existing.sha256 == sha256
        {
            log::debug!(
                "evidence_write_duplicate customer={} artifact={}",
                w.customer_id,
                existing.artifact_id
            );
            return Ok(WriteOutcome {
                artifact_id: existing.artifact_id.clone(),
                durability: existing.durability,
                duplicate: true,
                superseded: false,
            });
        }

        // 对象键每次都换新的不透明 id：键不可覆盖（§5.2），否则"旧对象"就没了。
        let object_id = new_artifact_id();
        let key = object_key(&w.customer_id, w.kind, &object_id, w.reported_at)
            .map_err(|_| WriteError::BadRequest("evidence_object_key_invalid"))?;

        let compressed = zstd::encode_all(w.content.as_bytes(), 3)
            .map_err(|err| WriteError::Backend(format!("compress body: {err}")))?;

        let meta = object_meta(
            &w.customer_id,
            w.kind,
            &w.subject_id,
            &w.schema_id,
            w.sensitivity,
            &sha256,
            w.command_id.as_deref(),
        );

        // D6：先对象、后索引。对象写成功但索引失败，只会留下可对账补回的孤儿对象。
        backend
            .objects
            .put(&key, compressed, &meta)
            .await
            .map_err(store_error)?;

        let now = Utc::now();
        let artifact_id = existing
            .as_ref()
            .map(|row| row.artifact_id.clone())
            .unwrap_or_else(new_artifact_id);
        let artifact = Artifact {
            artifact_id: artifact_id.clone(),
            tenant_id: w.customer_id.clone(),
            customer_id: w.customer_id.clone(),
            kind: w.kind,
            subtype: w.subtype.clone(),
            subject_type: w.subject_type.to_string(),
            subject_id: w.subject_id.clone(),
            gateway_id: w.gateway_id.clone(),
            agent_id: Some(w.subject_id.clone()),
            command_id: w.command_id.clone(),
            dedupe_key: w.command_id.clone().unwrap_or_else(|| artifact_id.clone()),
            schema_id: w.schema_id.clone(),
            sensitivity: w.sensitivity,
            retention_class,
            bucket: backend.bucket.clone(),
            object_key: key,
            size_bytes: w.content.len() as i64,
            sha256,
            verdict: w.verdict,
            marker_ids: w.marker_ids.clone(),
            source_ref: w.source_ref.clone(),
            source_sha256: None,
            durability: w.durability,
            reported_at: w.reported_at,
            stored_at: now,
            retention_until: now + chrono::Duration::days(retention_class.days()),
            legal_hold: false,
            state: crate::domain::ArtifactState::Stored,
        };

        let superseded = match &existing {
            Some(_) => {
                backend.index.update(&artifact).await.map_err(index_error)?;
                true
            }
            None => match backend.index.insert(&artifact).await {
                Ok(()) => false,
                Err(IndexError::Conflict) => {
                    // 并发重投：重新读一次，按拿到的那行决定是重投还是替换。
                    let again = match w.command_id.as_deref() {
                        Some(key) => backend
                            .index
                            .find_by_dedupe(&w.customer_id, w.kind, &w.subject_id, key)
                            .await
                            .map_err(index_error)?,
                        None => None,
                    };
                    match again {
                        Some(row) if row.sha256 == artifact.sha256 => {
                            return Ok(WriteOutcome {
                                artifact_id: row.artifact_id,
                                durability: row.durability,
                                duplicate: true,
                                superseded: false,
                            });
                        }
                        Some(_) => {
                            backend.index.update(&artifact).await.map_err(index_error)?;
                            true
                        }
                        None => {
                            return Err(WriteError::Backend("index conflict without row".into()));
                        }
                    }
                }
                Err(err) => return Err(index_error(err)),
            },
        };

        // 写成功了才计：重投（duplicate）在前面已经 return，什么都没写。
        // 自检探针不算：它是服务自己写的，看板要回答的是「外面的数据有没有进来」。
        if w.subject_id != PROBE_SUBJECT {
            self.ingest.record(&w.customer_id, now);
        }

        Ok(WriteOutcome {
            artifact_id,
            durability: w.durability,
            duplicate: false,
            superseded,
        })
    }

    /// 元数据读（不含正文）。所有"不能给"的理由统一回 `NotFound`。
    ///
    /// `key` 可以是证据 id（`art_…`），也可以是调查命令 id（`cmd_id`）——
    /// 两者都能定位到同一行，定位规则见 `find_visible`。
    pub async fn metadata(
        &self,
        principal: &ReadPrincipal,
        key: &str,
    ) -> Result<Artifact, ReadError> {
        let artifact = self.find_visible(principal, key).await?;
        Ok(artifact)
    }

    /// 看板的「累计写入条数 + 最后一次写入时间」，读取是 O(1)。
    ///
    /// 每个租户的第一次读会用一次 `count(*)` 对齐基线（进程重启后计数从 0 开始），
    /// 之后只读进程内的两个原子量 —— 秒级轮询不会变成反复扫表。
    pub async fn ingest_totals(
        &self,
        principal: &ReadPrincipal,
        tenant_id: &str,
    ) -> Result<IngestTotals, ReadError> {
        if !principal
            .tenant_ids
            .iter()
            .any(|tenant| tenant == tenant_id)
        {
            return Err(ReadError::NotFound);
        }
        if !self.ingest.is_seeded(tenant_id) {
            let baseline = match self.backends.for_tenant(tenant_id) {
                Some(backend) => backend
                    .index
                    .stats(
                        tenant_id,
                        DateTime::<Utc>::from_timestamp(0, 0).unwrap_or_default(),
                        Some(PROBE_SUBJECT),
                    )
                    .await
                    .map_err(|err| ReadError::Backend(err.to_string()))?,
                None => crate::infra::index::IndexStats::default(),
            };
            self.ingest.seed(
                tenant_id,
                baseline.received,
                baseline.last_stored_at.map(|at| at.timestamp_millis()),
            );
        }
        let (total, last_at_ms) = self.ingest.snapshot(tenant_id);
        Ok(IngestTotals { total, last_at_ms })
    }

    /// 流记录的累计入库计数（看板用）：与证据分开一条通道。
    ///
    /// 基线由 FlowStore 给出：PG 实现读取写入时维护的小表（O(1)），
    /// 内存实现按现有行统计；请求路径不再扫分区表。
    pub async fn flow_ingest_totals(
        &self,
        principal: &ReadPrincipal,
        tenant_id: &str,
    ) -> Result<IngestTotals, ReadError> {
        if !principal.can_read_flows()
            || !principal
                .tenant_ids
                .iter()
                .any(|tenant| tenant == tenant_id)
        {
            return Err(ReadError::NotFound);
        }
        let baseline = match self.backends.flows_for(tenant_id) {
            Some(store) => store
                .stats(tenant_id)
                .await
                .map_err(|err| ReadError::Backend(err.to_string()))?,
            None => FlowStoreStats::default(),
        };
        Ok(IngestTotals {
            total: baseline.total,
            last_at_ms: baseline.last_at_ms,
        })
    }

    /// 某租户在 `window` 里的落库条数与最后一条时间（看板「窗口内」那一栏用）。
    pub async fn stats(
        &self,
        principal: &ReadPrincipal,
        tenant_id: &str,
        window: chrono::Duration,
    ) -> Result<crate::infra::index::IndexStats, ReadError> {
        if !principal
            .tenant_ids
            .iter()
            .any(|tenant| tenant == tenant_id)
        {
            return Err(ReadError::NotFound);
        }
        // 未登记租户不泄露存在性：统计就是全 0（与列表同一个口径）。
        let Some(backend) = self.backends.for_tenant(tenant_id) else {
            return Ok(crate::infra::index::IndexStats::default());
        };
        backend
            .index
            .stats(tenant_id, Utc::now() - window, Some(PROBE_SUBJECT))
            .await
            .map_err(|err| ReadError::Backend(err.to_string()))
    }

    /// 主机流记录的时间倒序查询（`GET /internal/flows`）。
    ///
    /// 租户闸与证据读完全一致：不在调用方集合里 → 404；未登记客户 → 空页（不泄露存在性）。
    /// `cursor` 与证据列表同一口径（十进制 offset 的不透明串）。
    pub async fn list_flows(
        &self,
        principal: &ReadPrincipal,
        tenant_id: &str,
        filter: &FlowQuery,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<FlowPage, ReadError> {
        if !principal.can_read_flows() {
            return Err(ReadError::NotFound);
        }
        if !principal
            .tenant_ids
            .iter()
            .any(|tenant| tenant == tenant_id)
        {
            return Err(ReadError::NotFound);
        }
        let limit = limit.clamp(1, crate::domain::MAX_QUERY_LIMIT);
        let Some(store) = self.backends.flows_for(tenant_id) else {
            return Ok(FlowPage {
                rows: Vec::new(),
                next_cursor: None,
            });
        };
        // 多取一条判「还有没有下一页」，与索引列表同一口径。
        let mut rows = store
            .query(tenant_id, filter, limit + 1, cursor)
            .await
            .map_err(|err| ReadError::Backend(err.to_string()))?;
        let has_more = rows.len() > limit;
        rows.truncate(limit);
        let offset: usize = cursor.and_then(|raw| raw.parse().ok()).unwrap_or(0);
        Ok(FlowPage {
            rows,
            next_cursor: has_more.then(|| (offset + limit).to_string()),
        })
    }

    /// 内网关注会话的时间倒序查询（`GET /internal/flows/internal`）。
    ///
    /// 租户闸与窗口列表完全一致：不在调用方集合里 → 404；未登记客户 → 空页。
    pub async fn list_internal_flows(
        &self,
        principal: &ReadPrincipal,
        tenant_id: &str,
        filter: &InternalFlowQuery,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<InternalFlowPage, ReadError> {
        if !principal.can_read_flows() {
            return Err(ReadError::NotFound);
        }
        if !principal
            .tenant_ids
            .iter()
            .any(|tenant| tenant == tenant_id)
        {
            return Err(ReadError::NotFound);
        }
        let limit = limit.clamp(1, crate::domain::MAX_QUERY_LIMIT);
        let Some(store) = self.backends.flows_for(tenant_id) else {
            return Ok(InternalFlowPage {
                rows: Vec::new(),
                next_cursor: None,
            });
        };
        let mut rows = store
            .query_internal(tenant_id, filter, limit + 1, cursor)
            .await
            .map_err(|err| ReadError::Backend(err.to_string()))?;
        let has_more = rows.len() > limit;
        rows.truncate(limit);
        let offset: usize = cursor.and_then(|raw| raw.parse().ok()).unwrap_or(0);
        Ok(InternalFlowPage {
            rows,
            next_cursor: has_more.then(|| (offset + limit).to_string()),
        })
    }

    /// 「谁连过 `addr`」：入站看 `dstaddr`、出站看 `srcaddr`，按主机汇总。
    ///
    /// `plane` 必填：两个面在同一个对端上可能有逐字相同的窗口，不加平面会把同一批
    /// 字节算两遍。
    pub async fn flow_peers(
        &self,
        principal: &ReadPrincipal,
        tenant_id: &str,
        query: &FlowPeerQuery<'_>,
    ) -> Result<Vec<FlowPeerRow>, ReadError> {
        if !principal.can_read_flows() {
            return Err(ReadError::NotFound);
        }
        if !principal
            .tenant_ids
            .iter()
            .any(|tenant| tenant == tenant_id)
        {
            return Err(ReadError::NotFound);
        }
        let Some(store) = self.backends.flows_for(tenant_id) else {
            return Ok(Vec::new());
        };
        store
            .peers(
                tenant_id,
                query.plane,
                query.addr,
                query.since,
                query.until,
                query.limit.clamp(1, MAX_LIST_LIMIT),
            )
            .await
            .map_err(|err| ReadError::Backend(err.to_string()))
    }

    /// 流量拓扑的聚合查询（`GET /internal/flows/aggregate`）。
    ///
    /// 租户闸与 `/internal/flows` 完全一致；必须指定单个平面（不做跨面合并）。
    pub async fn flow_aggregate(
        &self,
        principal: &ReadPrincipal,
        tenant_id: &str,
        query: &FlowAggregateQuery,
    ) -> Result<FlowAggregatePage, ReadError> {
        if !principal.can_read_flows() {
            return Err(ReadError::NotFound);
        }
        if !principal
            .tenant_ids
            .iter()
            .any(|tenant| tenant == tenant_id)
        {
            return Err(ReadError::NotFound);
        }
        let mut query = query.clone();
        query.limit = query.limit.clamp(1, MAX_AGGREGATE_LIMIT);
        let Some(store) = self.backends.flows_for(tenant_id) else {
            return Ok(FlowAggregatePage {
                plane: query.plane.as_str().to_string(),
                total_edges: 0,
                hidden_edges: 0,
                truncated: false,
                edges: Vec::new(),
                buckets: Vec::new(),
                coverage: FlowCoverage {
                    truncated_windows: 0,
                    partial_windows: 0,
                },
            });
        };
        store
            .aggregate(tenant_id, &query)
            .await
            .map_err(|err| ReadError::Backend(err.to_string()))
    }

    /// 时间倒序列表。`tenant_id` 必须落在调用方的租户集合里。
    ///
    /// 过滤顺序是「先按索引取，再按可见性筛」：为了少查一次，按 `limit + 1` 取，
    /// 被敏感度/状态筛掉的行不占配额（代价是 `next_cursor` 可能比实际返回更靠后）。
    pub async fn list(
        &self,
        principal: &ReadPrincipal,
        tenant_id: &str,
        filter: &ListFilter,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<ListPage, ReadError> {
        // 探针行在**查询层**排除（不是取到一页之后再跳过）：5 分钟一条，后过滤会把它
        // 顶满第一页，真证据一条都进不来。调用方也不该能把它关掉 —— 那不是证据。
        let filter = ListFilter {
            exclude_subject: Some(PROBE_SUBJECT.to_string()),
            ..filter.clone()
        };
        if !principal
            .tenant_ids
            .iter()
            .any(|tenant| tenant == tenant_id)
        {
            return Err(ReadError::NotFound);
        }
        let limit = limit.clamp(1, MAX_LIST_LIMIT);
        // **读分流**：租户 = 客户，它决定去哪个库捞（读口本来就带着 `x-evidence-tenant`）。
        // 未登记租户不泄露存在性：列表就是空的。
        let Some(backend) = self.backends.for_tenant(tenant_id) else {
            return Ok(ListPage {
                artifacts: Vec::new(),
                next_cursor: None,
            });
        };
        let rows = backend
            .index
            .list(tenant_id, &filter, limit + 1, cursor)
            .await
            .map_err(|err| ReadError::Backend(err.to_string()))?;

        let mut artifacts = Vec::with_capacity(rows.len());
        for row in rows.iter().take(limit) {
            // 写探针是自检产物，不该混进人的证据列表（按 id 仍可读）。
            if row.subject_id == PROBE_SUBJECT {
                continue;
            }
            if principal.has_scope(row.kind)
                && principal.max_sensitivity >= row.sensitivity
                && row.state == crate::domain::ArtifactState::Stored
                && row.retention_until > Utc::now()
            {
                artifacts.push(row.clone());
            }
        }

        let offset: usize = cursor.and_then(|raw| raw.parse().ok()).unwrap_or(0);
        let next_cursor = (rows.len() > limit).then(|| (offset + limit).to_string());
        Ok(ListPage {
            artifacts,
            next_cursor,
        })
    }

    /// 代理读正文：不经签名 URL，直接把原文（已解压）交给调用方。
    ///
    /// 这是 `objects.kind = file` 下**唯一**的读正文通路（本地目录没有预签名）；
    /// `s3` 模式下用作“证据桶不可达”时的兼任路径（§7.1）。
    /// 可见性判断与元数据读完全一致：任何一条不满足都是 404。
    pub async fn read_content(
        &self,
        principal: &ReadPrincipal,
        key: &str,
    ) -> Result<(Artifact, Vec<u8>), ReadError> {
        let artifact = self.find_visible(principal, key).await?;
        // 正文跟索引必须读**同一个后端**：按记录自己的租户选，不看调用方。
        let Some(backend) = self.backends.for_tenant(&artifact.tenant_id) else {
            return Err(ReadError::NotFound);
        };
        let stored = backend
            .objects
            .get(&artifact.object_key)
            .await
            .map_err(|err| ReadError::Backend(err.to_string()))?
            .ok_or_else(|| {
                // 索引说有、对象没了：这是存储故障/待对账，不能答 404。
                ReadError::Backend(format!(
                    "object {} for artifact {} is missing",
                    artifact.object_key, artifact.artifact_id
                ))
            })?;
        let body = zstd::decode_all(stored.as_slice()).map_err(|err| {
            ReadError::Backend(format!("decompress {}: {err}", artifact.object_key))
        })?;
        // P0 的审计就是这一行（与 presign 同一口径）。
        log::info!(
            "evidence_content tenant={} artifact={} kind={} bytes={}",
            artifact.tenant_id,
            artifact.artifact_id,
            artifact.kind.as_str(),
            body.len()
        );
        Ok((artifact, body))
    }

    /// 短签名：单对象、≤ 60s。`key` 同元数据读：证据 id 或调查命令 id。
    pub async fn presign(
        &self,
        principal: &ReadPrincipal,
        key: &str,
        ttl: Duration,
    ) -> Result<PresignOutcome, ReadError> {
        let artifact = self.find_visible(principal, key).await?;
        let ttl = ttl.min(MAX_PRESIGN_TTL);
        let Some(backend) = self.backends.for_tenant(&artifact.tenant_id) else {
            return Err(ReadError::NotFound);
        };
        let url = backend
            .objects
            .presign_get(&artifact.object_key, ttl)
            .await
            .map_err(|err| match err {
                crate::infra::StoreError::Unsupported(action) => {
                    ReadError::Unsupported(action.to_string())
                }
                other => ReadError::Backend(other.to_string()),
            })?;
        // P0 的审计就是这一行（落库的 evidence_audit 表在 P1）。
        log::info!(
            "evidence_presign tenant={} artifact={} kind={} ttl_s={}",
            artifact.tenant_id,
            artifact.artifact_id,
            artifact.kind.as_str(),
            ttl.as_secs()
        );
        Ok(PresignOutcome {
            artifact_id: artifact.artifact_id,
            url,
            expires_in_seconds: ttl.as_secs(),
            expires_at: Utc::now() + chrono::Duration::from_std(ttl).unwrap_or_default(),
        })
    }

    /// 记录一次探针结果（由 [`crate::probe::ProbeRunner`] 在真正打完写端点后调用）。
    pub(crate) fn record_probe_result(&self, ok: bool, latency_ms: u64) {
        let Some(probe) = &self.probe else {
            return;
        };
        let now = Utc::now();
        let mut status = probe.write().expect("probe status poisoned");
        status.last_at = Some(now);
        status.last_at_ms = Some(now.timestamp_millis().max(0) as u64);
        status.last_latency_ms = Some(latency_ms);
        if ok {
            status.last_ok = Some(true);
            status.consecutive_failures = 0;
        } else {
            status.last_ok = Some(false);
            status.consecutive_failures = status.consecutive_failures.saturating_add(1);
        }
    }

    /// 清掉超过保留期的探针产物（对象 + 索引行），返回清除条数。
    /// 只动 `subject_id = _probe` 的行，不碰真证据。
    ///
    /// 取的是**最旧**的那批（`Index::expired`）：以前是「取最新一页、页内没有过期行就收工」，
    /// 而探针 5 分钟一条、一页 `MAX_LIST_LIMIT` 条只覆盖十几个小时，永远够不到 24 小时的
    /// 保留期边界 —— 于是过期行一行也删不掉，探针行只增不减，最后把真证据挤出第一页。
    pub async fn purge_probes(
        &self,
        tenant_id: &str,
        retention: Duration,
    ) -> Result<u64, ReadError> {
        // 探针清理也跟客户走：探针写在哪个后端就清哪个后端；未登记客户没有可清的。
        let Some(backend) = self.backends.for_tenant(tenant_id) else {
            return Ok(0);
        };
        let cutoff = Utc::now() - chrono::Duration::from_std(retention).unwrap_or_default();
        let mut purged = 0u64;
        loop {
            let rows = backend
                .index
                .expired(tenant_id, PROBE_SUBJECT, cutoff, MAX_LIST_LIMIT)
                .await
                .map_err(|err| ReadError::Backend(err.to_string()))?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                // 先对象、后行：对象删失败就留着行，下次还能重试；反过来会留孤儿对象。
                backend
                    .objects
                    .delete(&row.object_key)
                    .await
                    .map_err(|err| ReadError::Backend(err.to_string()))?;
                backend
                    .index
                    .delete(tenant_id, &row.artifact_id)
                    .await
                    .map_err(|err| ReadError::Backend(err.to_string()))?;
                purged += 1;
            }
        }
        if let Some(probe) = &self.probe {
            probe.write().expect("probe status poisoned").purged_total += purged;
        }
        Ok(purged)
    }

    /// 定位一行可见的产物。
    ///
    /// `key` 先当**证据 id**（`art_…`，列表行里给内部导航用）找；找不到再当
    /// **调查命令 id**（`cmd_id`，发起调查的人手里只有这个）找。两套 id 不混用：
    /// 证据 id 不透明、命令 id 也不应该长成 `art_`，先后顺序只是实现细节。
    async fn find_visible(
        &self,
        principal: &ReadPrincipal,
        key: &str,
    ) -> Result<Artifact, ReadError> {
        let mut found = None;
        for tenant in &principal.tenant_ids {
            let Some(backend) = self.backends.for_tenant(tenant) else {
                continue;
            };
            if let Some(row) = backend
                .index
                .get(tenant, key)
                .await
                .map_err(|err| ReadError::Backend(err.to_string()))?
            {
                found = Some(row);
                break;
            }
        }
        if found.is_none() {
            for tenant in &principal.tenant_ids {
                let Some(backend) = self.backends.for_tenant(tenant) else {
                    continue;
                };
                if let Some(row) = backend
                    .index
                    .find_by_command(tenant, key)
                    .await
                    .map_err(|err| ReadError::Backend(err.to_string()))?
                {
                    found = Some(row);
                    break;
                }
            }
        }
        let artifact = found.ok_or(ReadError::NotFound)?;
        if !principal.has_scope(artifact.kind) {
            return Err(ReadError::NotFound);
        }
        if principal.max_sensitivity < artifact.sensitivity {
            return Err(ReadError::NotFound);
        }
        if artifact.state != crate::domain::ArtifactState::Stored {
            return Err(ReadError::NotFound);
        }
        if artifact.retention_until <= Utc::now() {
            return Err(ReadError::NotFound);
        }
        Ok(artifact)
    }
}

/// 七个自描述字段：没有它们，"索引是衍生物"就只是口号（§5.2）。
fn object_meta(
    tenant_id: &str,
    kind: Kind,
    subject_id: &str,
    schema_id: &str,
    sensitivity: Sensitivity,
    sha256: &str,
    command_id: Option<&str>,
) -> ObjectMeta {
    let mut meta = vec![
        ("tenant-id".to_string(), tenant_id.to_string()),
        ("kind".to_string(), kind.as_str().to_string()),
        ("subject-id".to_string(), subject_id.to_string()),
        ("schema-id".to_string(), schema_id.to_string()),
        ("sensitivity".to_string(), sensitivity.as_str().to_string()),
        ("sha256".to_string(), sha256.to_string()),
    ];
    if let Some(command_id) = command_id {
        meta.push(("command-id".to_string(), command_id.to_string()));
    }
    meta
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn index_error(err: IndexError) -> WriteError {
    WriteError::Backend(err.to_string())
}

fn store_error(err: StoreError) -> WriteError {
    match err {
        // 键不合法是服务端拼键的 bug：重试无用，按 400 回（不要把编程错误
        // 伪装成临时故障，让 sink 反复重投到 rescue 里）。
        StoreError::InvalidKey(message) => {
            log::error!("evidence_object_key_invalid: {message}");
            WriteError::BadRequest("evidence_object_key_invalid")
        }
        // 写路径目前没有实现会返回它；真出现也算能力/配置错，不当临时故障。
        StoreError::Unsupported(action) => {
            log::error!("evidence_write_unsupported: {action}");
            WriteError::BadRequest("evidence_write_unsupported")
        }
        StoreError::Backend(message) => WriteError::Backend(message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 计数器的两条不变量：写一次加一次；对齐基线只往上抬，不把已计过的写抹掉。
    #[test]
    fn ingest_counter_never_loses_writes_or_the_baseline() {
        let counter = IngestCounter::default();
        assert_eq!(counter.snapshot("t-1"), (0, None));

        let first = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).expect("valid");
        let second = DateTime::<Utc>::from_timestamp(1_700_000_042, 0).expect("valid");
        counter.record("t-1", second);
        counter.record("t-1", first);
        assert_eq!(
            counter.snapshot("t-1"),
            (2, Some(1_700_000_042_000)),
            "最后一次时间取最大值，写序不依赖调用顺序"
        );

        // 进程重启后的基线：库里已经有 10 行，计数不能被抹回 2。
        counter.seed("t-1", 10, Some(1_600_000_000_000));
        assert!(counter.is_seeded("t-1"));
        assert_eq!(counter.snapshot("t-1"), (10, Some(1_700_000_042_000)));

        // 对齐基线之后再写：从基线往上加。
        counter.record("t-1", second);
        assert_eq!(counter.snapshot("t-1").0, 11);
    }
}
