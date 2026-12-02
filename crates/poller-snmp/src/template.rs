//! SNMP YAML template schema & loader compatible with all files in `templates/snmp/*.yaml`.

use crate::SnmpError;
use crate::yaml::parse_yaml_to_value;
use serde::{Deserialize, Deserializer};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct SnmpTemplate {
    pub id: String,
    pub name: String,
    pub vendor: String,
    #[serde(default = "default_snmp_version")]
    pub snmp_version_default: String,
    #[serde(default = "default_poll_timeout_ms")]
    pub poll_timeout_ms: u64,
    #[serde(default)]
    pub checks: Vec<SnmpCheckSpec>,
}

fn default_snmp_version() -> String {
    "2c".to_string()
}

fn default_poll_timeout_ms() -> u64 {
    3000
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckKind {
    Scalar,
    Table,
    TableAggregate,
    TableRatio,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScalarValueType {
    Gauge,
    TimeticksSec,
    StringInfo,
    Bitmask,
    Counter32Rate,
    Counter64Rate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AggregateOp {
    Avg,
    Max,
    Min,
    Sum,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum TemplateState {
    Ok,
    Warn,
    Crit,
    Unknown,
}

impl TemplateState {
    pub fn as_service_state(self) -> shared_proto::ServiceState {
        match self {
            Self::Ok => shared_proto::ServiceState::Ok,
            Self::Warn => shared_proto::ServiceState::Warn,
            Self::Crit => shared_proto::ServiceState::Crit,
            Self::Unknown => shared_proto::ServiceState::Unknown,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ThresholdSpec {
    pub warn_above: Option<f64>,
    pub crit_above: Option<f64>,
    pub warn_below: Option<f64>,
    pub crit_below: Option<f64>,
}

impl ThresholdSpec {
    /// Evaluates thresholds against a numeric value (`CRIT` takes precedence over `WARN`).
    pub fn evaluate(&self, value: f64) -> shared_proto::ServiceState {
        if self.crit_above.is_some_and(|c| value > c) || self.crit_below.is_some_and(|c| value < c)
        {
            return shared_proto::ServiceState::Crit;
        }
        if self.warn_above.is_some_and(|w| value > w) || self.warn_below.is_some_and(|w| value < w)
        {
            return shared_proto::ServiceState::Warn;
        }
        shared_proto::ServiceState::Ok
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct BitmaskRule {
    pub bit: u8,
    pub label: String,
    pub state: TemplateState,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StateFromEnumSpec {
    pub column: Option<String>,
    #[serde(deserialize_with = "deserialize_int_key_map")]
    pub map: HashMap<i64, TemplateState>,
    #[serde(default = "default_enum_fallback")]
    pub default: TemplateState,
}

fn default_enum_fallback() -> TemplateState {
    TemplateState::Unknown
}

fn deserialize_int_key_map<'de, D>(
    deserializer: D,
) -> Result<HashMap<i64, TemplateState>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = HashMap::<String, TemplateState>::deserialize(deserializer)?;
    let mut out = HashMap::with_capacity(raw.len());
    for (k, v) in raw {
        let parsed = k
            .trim()
            .parse::<i64>()
            .map_err(serde::de::Error::custom)?;
        out.insert(parsed, v);
    }
    Ok(out)
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TableFilterSpec {
    #[serde(default)]
    pub exclude_if_admin_down: bool,
    pub exclude_name_regex: Option<String>,
    pub include_only_values: Option<IncludeValuesFilter>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IncludeValuesFilter {
    pub column: String,
    pub values: Vec<i64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ComputedRatioSpec {
    pub numerator: String,
    pub denominator: String,
    pub metric_key: String,
    pub unit: Option<String>,
    pub thresholds: Option<ThresholdSpec>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TableMetricSpec {
    pub key: String,
    pub column: String,
    #[serde(default = "default_table_metric_value_type")]
    pub value_type: ScalarValueType,
    pub multiplier: Option<f64>,
    pub unit: Option<String>,
    pub thresholds: Option<ThresholdSpec>,
}

fn default_table_metric_value_type() -> ScalarValueType {
    ScalarValueType::Gauge
}

#[derive(Debug, Clone, Deserialize)]
pub struct SnmpCheckSpec {
    pub id: String,
    pub service_name: Option<String>,
    pub service_name_template: Option<String>,
    pub kind: CheckKind,
    pub oid: Option<String>,
    pub fallback_table_avg_oid: Option<String>,
    pub value_type: Option<ScalarValueType>,
    pub aggregate: Option<AggregateOp>,
    pub scale: Option<f64>,
    #[serde(default)]
    pub optional: bool,
    pub metric_key: Option<String>,
    pub unit: Option<String>,
    pub thresholds: Option<ThresholdSpec>,
    pub name_oid: Option<String>,
    pub match_name_regex: Option<String>,
    pub used_oid: Option<String>,
    pub total_oid: Option<String>,
    #[serde(default)]
    pub columns: HashMap<String, String>,
    pub filters: Option<TableFilterSpec>,
    pub state_from_enum: Option<StateFromEnumSpec>,
    #[serde(default)]
    pub bitmask_rules: Vec<BitmaskRule>,
    pub computed_ratio: Option<ComputedRatioSpec>,
    #[serde(default)]
    pub printer_supply_mode: bool,
    #[serde(default)]
    pub metrics: Vec<TableMetricSpec>,
}

/// Parses an SNMP template YAML string into `SnmpTemplate`.
pub fn parse_template_yaml(yaml_str: &str) -> Result<SnmpTemplate, SnmpError> {
    let val = parse_yaml_to_value(yaml_str)?;
    serde_json::from_value::<SnmpTemplate>(val)
        .map_err(|e| SnmpError::YamlParse(format!("template schema mismatch: {e}")))
}

/// Loads all `*.yaml` / `*.yml` templates from `dir`, keyed by `template.id` (non-blocking via `spawn_blocking`).
pub async fn load_templates_from_dir(
    dir: &Path,
) -> Result<HashMap<String, SnmpTemplate>, SnmpError> {
    let dir_buf = dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let mut templates = HashMap::new();
        for entry_res in std::fs::read_dir(&dir_buf)? {
            let entry = entry_res?;
            let path = entry.path();
            let is_yaml = path.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
                ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml")
            });
            if !is_yaml {
                continue;
            }
            let content = std::fs::read_to_string(&path)?;
            let tpl = parse_template_yaml(&content)?;
            templates.insert(tpl.id.clone(), tpl);
        }
        Ok(templates)
    })
    .await
    .map_err(|e| SnmpError::Io(std::io::Error::other(e.to_string())))?
}
