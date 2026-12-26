use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::types::PolicyAction;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GateConfig {
    #[serde(default)]
    pub gate: GateSettings,
    #[serde(default)]
    pub folding: FoldingSettings,
    #[serde(default)]
    pub firewall: FirewallSettings,
    #[serde(default)]
    pub servers: BTreeMap<String, UpstreamServerConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateSettings {
    #[serde(default = "default_hud_bind")]
    pub hud_bind: String,
    #[serde(default = "default_db_path")]
    pub db_path: String,
    #[serde(default = "default_approval_timeout")]
    pub approval_timeout_secs: u64,
    #[serde(default = "default_restart_max")]
    pub max_restart_backoff_secs: u64,
    #[serde(default)]
    pub disable_hud: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FoldingSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_fold_threshold")]
    pub max_inline_bytes: usize,
    #[serde(default = "default_chunk_bytes")]
    pub chunk_bytes: usize,
    #[serde(default = "default_true")]
    pub strip_base64_blobs: bool,
    #[serde(default = "default_base64_min")]
    pub min_base64_chars: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallSettings {
    #[serde(default = "default_policy_action")]
    pub default_action: PolicyAction,
    #[serde(default = "default_true")]
    pub block_rug_pulls: bool,
    #[serde(default = "default_true")]
    pub block_critical_poisoning: bool,
    #[serde(default = "default_rules")]
    pub rules: Vec<PolicyRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRule {
    pub name: String,
    #[serde(default = "default_star")]
    pub server: String,
    #[serde(default = "default_star")]
    pub tool: String,
    pub action: PolicyAction,
    #[serde(default)]
    pub arg_regex: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamServerConfig {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub command: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl UpstreamServerConfig {
    pub fn normalized_url(&self) -> Option<&str> {
        self.url.as_deref().map(str::trim).filter(|s| !s.is_empty())
    }

    pub fn is_http(&self) -> bool {
        self.normalized_url().is_some()
    }

    pub fn display_target(&self) -> &str {
        self.normalized_url().unwrap_or(self.command.as_str())
    }
}

fn default_hud_bind() -> String {
    "127.0.0.1:4770".to_string()
}
fn default_db_path() -> String {
    "mcp-gate.db".to_string()
}
fn default_approval_timeout() -> u64 {
    120
}
fn default_restart_max() -> u64 {
    15
}
fn default_true() -> bool {
    true
}
fn default_fold_threshold() -> usize {
    8192
}
fn default_chunk_bytes() -> usize {
    3072
}
fn default_base64_min() -> usize {
    2048
}
fn default_policy_action() -> PolicyAction {
    PolicyAction::Allow
}
fn default_star() -> String {
    "*".to_string()
}

fn default_rules() -> Vec<PolicyRule> {
    vec![
        PolicyRule {
            name: "deny-secret-exfil".into(),
            server: "*".into(),
            tool: "*".into(),
            action: PolicyAction::Deny,
            arg_regex: Some(r"(?i)(\.ssh[/\\]id_|aws_secret_access_key|/etc/shadow|ntds\.dit)".into()),
            reason: Some("Blocked access to high-value credential path".into()),
        },
        PolicyRule {
            name: "ask-destructive-ops".into(),
            server: "*".into(),
            tool: "*delete*|*drop*|*remove*|*destroy*|*kill*|*exec*|*shell*|*run_command*|*write*|*push*".into(),
            action: PolicyAction::Ask,
            arg_regex: None,
            reason: Some("Destructive, write, or shell tool requires explicit human approval".into()),
        },
    ]
}

impl Default for GateSettings {
    fn default() -> Self {
        Self {
            hud_bind: default_hud_bind(),
            db_path: default_db_path(),
            approval_timeout_secs: default_approval_timeout(),
            max_restart_backoff_secs: default_restart_max(),
            disable_hud: false,
        }
    }
}

impl Default for FoldingSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            max_inline_bytes: default_fold_threshold(),
            chunk_bytes: default_chunk_bytes(),
            strip_base64_blobs: true,
            min_base64_chars: default_base64_min(),
        }
    }
}

impl Default for FirewallSettings {
    fn default() -> Self {
        Self {
            default_action: PolicyAction::Allow,
            block_rug_pulls: true,
            block_critical_poisoning: true,
            rules: default_rules(),
        }
    }
}

impl GateConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config at {}", path.display()))?;
        let cfg: GateConfig = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML config at {}", path.display()))?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let content = toml::to_string_pretty(self).context("failed to serialize config")?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, content)
            .with_context(|| format!("failed to write config at {}", path.display()))?;
        Ok(())
    }

    pub fn resolved_db_path(&self, config_path: Option<&Path>) -> PathBuf {
        let p = PathBuf::from(&self.gate.db_path);
        if p.is_absolute() {
            return p;
        }
        if let Some(base) = config_path.and_then(|c| c.parent())
            && !base.as_os_str().is_empty()
        {
            return base.join(p);
        }
        p
    }
}
