use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamTool {
    pub server: String,
    pub name: String,
    pub description: String,
    #[serde(default)]
    pub input_schema: Value,
    pub schema_hash: String,
    pub raw_schema_bytes: usize,
    #[serde(default)]
    pub poisoning_flags: Vec<PoisoningAlert>,
    #[serde(default)]
    pub rug_pull_detected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoisoningAlert {
    pub rule: String,
    pub severity: AlertSeverity,
    pub detail: String,
    pub location: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PolicyAction {
    Allow,
    Ask,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub action: PolicyAction,
    pub matched_rule: String,
    pub reason: String,
    pub alerts: Vec<PoisoningAlert>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingApproval {
    pub id: String,
    pub created_at: String,
    pub server: String,
    pub tool: String,
    pub arguments: Value,
    pub reason: String,
    pub alerts: Vec<PoisoningAlert>,
    pub rug_pull: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalResolution {
    Approved,
    Denied,
    TimedOut,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    pub timestamp: String,
    pub server: String,
    pub tool: String,
    pub decision: String,
    pub reason: String,
    pub duration_ms: i64,
    pub raw_response_bytes: i64,
    pub returned_bytes: i64,
    pub fold_id: Option<String>,
    pub alerts_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FoldedPayload {
    pub fold_id: String,
    pub created_at: String,
    pub server: String,
    pub tool: String,
    pub raw_bytes: usize,
    pub preview_bytes: usize,
    pub stripped_blobs: usize,
    pub preview_text: String,
    pub chunk_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FoldChunk {
    pub chunk_index: usize,
    pub content: String,
    pub byte_offset: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamHealth {
    pub name: String,
    pub command: String,
    pub status: String,
    pub tool_count: usize,
    pub raw_schema_bytes: usize,
    pub restart_count: u32,
    pub last_error: Option<String>,
    pub quarantined_tools: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateMetrics {
    pub upstream_servers: usize,
    pub total_upstream_tools: usize,
    pub exposed_meta_tools: usize,
    pub raw_schema_bytes: usize,
    pub meta_schema_bytes: usize,
    pub est_turn1_tokens_raw: usize,
    pub est_turn1_tokens_gate: usize,
    pub est_turn1_savings_pct: f64,
    pub total_calls: i64,
    pub blocked_calls: i64,
    pub total_folded_bytes_saved: i64,
    pub pending_approvals: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HudEvent {
    ApprovalRequested {
        approval: PendingApproval,
    },
    ApprovalResolved {
        id: String,
        resolution: ApprovalResolution,
    },
    CallCompleted {
        entry: AuditEntry,
    },
    RugPullDetected {
        server: String,
        tool: String,
        old_hash: String,
        new_hash: String,
    },
    ServerStateChanged {
        health: UpstreamHealth,
    },
}

pub fn estimate_tokens(bytes: usize) -> usize {
    bytes.div_ceil(4)
}
