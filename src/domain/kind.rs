//! 闭集词表：`kind` / `sensitivity` / `verdict` / `retention_class`。
//!
//! 三条纪律（对应设计稿 §4.1 / §5.1）：
//! - **只增不改名**：语义变了就开新 `kind`，不给旧名字换含义；
//! - **敏感度是有序的**：授权按「调用方上限 ≥ 对象档位」比较，所以顺序本身是契约；
//! - **保留期只由 kind × sensitivity 推导**，不由写入方声明（否则一句 `retention=1d`
//!   就能把合规证据删掉）。

use serde::{Deserialize, Serialize};

/// 一份产物是什么。与设计稿 §4.1 的清单一一对应。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// 调查报告（agentd 的 ` IVSREP: ` 帧）。
    InvestigationReport,
    /// 网关体检报告（gwlinkd 的 `wparse run diagnose`）。
    DiagnoseReport,
    /// Agent 自检报告（自检通道 `command_kind=diagnose`，`wist.selfcheck.agent/v1`）。
    ///
    /// 与 `DiagnoseReport` 分开：后者是网关体检，这条是 agent 自身诊断（旧 `investigate topic=diagnose`）。
    AgentDiagnoseReport,
    /// 限时流量观测窗口结束摘要（`command_kind=watch_flow`，`wist.watchflow.report/v1`）。
    WatchFlowReport,
    /// 命令执行日志 / 任务记录。
    CommandLog,
    /// `ActionPlan` 的原始输出。
    ActionOutput,
    /// 升级前置 / 兼容性检查。
    UpgradePreflight,
    /// 支持包。
    SupportBundle,
    /// 合规基线扫描。
    ComplianceScan,
    /// 分析 / AI 派生物（跟随 `source_ref`，不得长于来源）。
    Derived,
}

impl Kind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvestigationReport => "investigation_report",
            Self::DiagnoseReport => "diagnose_report",
            Self::AgentDiagnoseReport => "agent_diagnose_report",
            Self::WatchFlowReport => "watch_flow_report",
            Self::CommandLog => "command_log",
            Self::ActionOutput => "action_output",
            Self::UpgradePreflight => "upgrade_preflight",
            Self::SupportBundle => "support_bundle",
            Self::ComplianceScan => "compliance_scan",
            Self::Derived => "derived",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "investigation_report" => Self::InvestigationReport,
            "diagnose_report" => Self::DiagnoseReport,
            "agent_diagnose_report" => Self::AgentDiagnoseReport,
            "watch_flow_report" => Self::WatchFlowReport,
            "command_log" => Self::CommandLog,
            "action_output" => Self::ActionOutput,
            "upgrade_preflight" => Self::UpgradePreflight,
            "support_bundle" => Self::SupportBundle,
            "compliance_scan" => Self::ComplianceScan,
            "derived" => Self::Derived,
            _ => return None,
        })
    }

    /// 对象键里的扩展名段（正文是什么形态）。
    pub const fn object_ext(self) -> &'static str {
        match self {
            Self::CommandLog | Self::ActionOutput => "log",
            Self::SupportBundle => "tar",
            _ => "json",
        }
    }
}

/// 正文的敏感度档。**有序**：`rank()` 越大越敏感。
///
/// 与调查题面注册表共用同一个类型（D3 单一真源）：不再在证据服务里维护第二份词表。
pub use wist_contracts::investigation::InvestigationSensitivity as Sensitivity;

/// 结论。只收闭集值；正文里的自由文本摘要不进索引（§5.1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Ok,
    Warn,
    Fail,
    Unknown,
}

impl Verdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "ok" | "pass" | "normal" => Self::Ok,
            "warn" | "warning" | "tight" => Self::Warn,
            "fail" | "failed" | "error" => Self::Fail,
            _ => Self::Unknown,
        }
    }
}

/// 保留档：写入时定型，清理作业只按 `retention_until` 走。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RetentionClass {
    R7d,
    R30d,
    R90d,
    R180d,
}

impl RetentionClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::R7d => "r7d",
            Self::R30d => "r30d",
            Self::R90d => "r90d",
            Self::R180d => "r180d",
        }
    }

    pub const fn days(self) -> i64 {
        match self {
            Self::R7d => 7,
            Self::R30d => 30,
            Self::R90d => 90,
            Self::R180d => 180,
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "r7d" => Self::R7d,
            "r30d" => Self::R30d,
            "r90d" => Self::R90d,
            "r180d" => Self::R180d,
            _ => return None,
        })
    }

    /// `kind × sensitivity → 保留档`（§8.1）。
    ///
    /// `derived` 跟随来源，不在这里推导：没有 `source_ref` 就不该落库。
    pub fn resolve(kind: Kind, sensitivity: Sensitivity) -> Option<Self> {
        Some(match kind {
            Kind::InvestigationReport => match sensitivity {
                Sensitivity::Metrics => Self::R180d,
                Sensitivity::Paths => Self::R30d,
                Sensitivity::CommandLines => Self::R7d,
                Sensitivity::Identities => Self::R30d,
                Sensitivity::SecretMetadata => Self::R7d,
                Sensitivity::SecurityPosture => Self::R90d,
            },
            Kind::DiagnoseReport => Self::R30d,
            Kind::AgentDiagnoseReport => Self::R30d,
            Kind::WatchFlowReport => Self::R30d,
            Kind::CommandLog => Self::R30d,
            Kind::ActionOutput => Self::R90d,
            Kind::UpgradePreflight => Self::R30d,
            Kind::SupportBundle => Self::R90d,
            Kind::ComplianceScan => Self::R180d,
            Kind::Derived => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitivity_order_matches_the_authorization_contract() {
        assert!(Sensitivity::Metrics < Sensitivity::Paths);
        assert!(Sensitivity::Paths < Sensitivity::CommandLines);
        assert!(Sensitivity::SecurityPosture.rank() > Sensitivity::Identities.rank());
    }

    #[test]
    fn retention_follows_kind_and_sensitivity() {
        assert_eq!(
            RetentionClass::resolve(Kind::InvestigationReport, Sensitivity::CommandLines),
            Some(RetentionClass::R7d)
        );
        assert_eq!(
            RetentionClass::resolve(Kind::InvestigationReport, Sensitivity::Metrics),
            Some(RetentionClass::R180d)
        );
        assert_eq!(
            RetentionClass::resolve(Kind::DiagnoseReport, Sensitivity::Paths),
            Some(RetentionClass::R30d)
        );
        assert_eq!(
            RetentionClass::resolve(Kind::AgentDiagnoseReport, Sensitivity::Paths),
            Some(RetentionClass::R30d)
        );
        assert_eq!(
            RetentionClass::resolve(Kind::WatchFlowReport, Sensitivity::Paths),
            Some(RetentionClass::R30d)
        );
        // 派生物跟随来源，不能自行推导。
        assert_eq!(
            RetentionClass::resolve(Kind::Derived, Sensitivity::Paths),
            None
        );
    }

    #[test]
    fn kind_round_trips_through_text() {
        for kind in [
            Kind::InvestigationReport,
            Kind::DiagnoseReport,
            Kind::AgentDiagnoseReport,
            Kind::WatchFlowReport,
            Kind::CommandLog,
            Kind::ActionOutput,
            Kind::UpgradePreflight,
            Kind::SupportBundle,
            Kind::ComplianceScan,
            Kind::Derived,
        ] {
            assert_eq!(Kind::parse(kind.as_str()), Some(kind));
        }
    }
}
