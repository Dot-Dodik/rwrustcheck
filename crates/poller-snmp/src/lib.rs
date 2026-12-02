//! Generic YAML-driven async SNMPv2c/v3 poller with concurrency limiting and 64-bit counter caching.

pub mod aes128_cfb;
pub mod client;
pub mod counter_cache;
pub mod pdu;
pub mod template;
pub mod yaml;

use crate::client::{SnmpTarget, SnmpTransport};
use crate::counter_cache::CounterCache;
use crate::pdu::{Oid, SnmpValue};
use crate::template::{
    AggregateOp, CheckKind, ScalarValueType, SnmpCheckSpec, SnmpTemplate, ThresholdSpec,
};
use chrono::{DateTime, Utc};
use regex_automata::meta::Regex;
use shared_proto::{CheckResult, MetricPoint, ServiceState};
use std::collections::{BTreeMap, HashMap};
use std::str::FromStr;
use std::sync::Arc;
use thiserror::Error;
use tokio::sync::Semaphore;

/// Errors returned by `poller-snmp`.
#[derive(Debug, Error)]
pub enum SnmpError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("YAML parse error: {0}")]
    YamlParse(String),

    #[error("invalid OID '{0}'")]
    InvalidOid(String),

    #[error("invalid regex '{0}': {1}")]
    InvalidRegex(String, String),

    #[error("BER codec error: {0}")]
    Ber(String),

    #[error("SNMPv3 authentication/privacy error: {0}")]
    Auth(String),

    #[error("SNMP request timed out")]
    Timeout,

    #[error("SNMP agent returned error-status {0}")]
    AgentError(i32),
}

/// Async SNMP poller executing template checks under a bounded concurrency semaphore.
pub struct SnmpPoller<T: SnmpTransport> {
    transport: Arc<T>,
    semaphore: Arc<Semaphore>,
    counter_cache: CounterCache,
}

impl<T: SnmpTransport> SnmpPoller<T> {
    pub fn new(transport: Arc<T>, max_concurrent_polls: usize) -> Self {
        Self {
            transport,
            semaphore: Arc::new(Semaphore::new(max_concurrent_polls.max(1))),
            counter_cache: CounterCache::new(),
        }
    }

    pub fn counter_cache(&self) -> &CounterCache {
        &self.counter_cache
    }

    /// Polls all checks defined in `template` for a single device, respecting the concurrency semaphore.
    pub async fn poll_host(
        &self,
        host_id: &str,
        target: &SnmpTarget,
        template: &SnmpTemplate,
        now: DateTime<Utc>,
    ) -> Result<Vec<CheckResult>, SnmpError> {
        let _permit = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| SnmpError::Timeout)?;

        let mut results = Vec::new();
        for check in &template.checks {
            match check.kind {
                CheckKind::Scalar => {
                    if let Some(res) = self.eval_scalar(host_id, target, check, now).await? {
                        results.push(res);
                    }
                }
                CheckKind::TableAggregate => {
                    if let Some(res) = self
                        .eval_table_aggregate(host_id, target, check, now)
                        .await?
                    {
                        results.push(res);
                    }
                }
                CheckKind::TableRatio => {
                    if let Some(res) = self.eval_table_ratio(host_id, target, check, now).await? {
                        results.push(res);
                    }
                }
                CheckKind::Table => {
                    let mut rows = self.eval_table(host_id, target, check, now).await?;
                    results.append(&mut rows);
                }
            }
        }
        Ok(results)
    }

    async fn eval_scalar(
        &self,
        host_id: &str,
        target: &SnmpTarget,
        check: &SnmpCheckSpec,
        now: DateTime<Utc>,
    ) -> Result<Option<CheckResult>, SnmpError> {
        let service_name = check
            .service_name
            .clone()
            .unwrap_or_else(|| check.id.clone());
        let oid_str = check.oid.as_deref().ok_or_else(|| {
            SnmpError::YamlParse(format!("scalar check '{}' missing oid", check.id))
        })?;
        let oid = Oid::from_str(oid_str)?;

        let val_opt = self.transport.get_scalar(target, &oid).await?;
        let Some(val) = val_opt else {
            if let Some(ref fb_oid_str) = check.fallback_table_avg_oid {
                let fb_oid = Oid::from_str(fb_oid_str)?;
                let rows = self.transport.walk_subtree(target, &fb_oid).await?;
                if !rows.is_empty() {
                    let nums: Vec<f64> = rows.iter().filter_map(|vb| vb.value.as_f64()).collect();
                    if !nums.is_empty() {
                        let avg = nums.iter().sum::<f64>() / nums.len() as f64;
                        return Ok(Some(build_numeric_check(
                            host_id,
                            &service_name,
                            avg,
                            check,
                            now,
                        )));
                    }
                }
            }
            if check.optional {
                return Ok(None);
            }
            return Ok(Some(CheckResult {
                host_id: host_id.to_string(),
                service_name: Some(service_name),
                state: ServiceState::Unknown.as_code(),
                summary: format!("OID {oid} not present"),
                metrics: Vec::new(),
                timestamp_utc: now,
                ttl_sec: None,
            }));
        };

        if check.value_type == Some(ScalarValueType::StringInfo) {
            return Ok(Some(CheckResult {
                host_id: host_id.to_string(),
                service_name: Some(service_name),
                state: ServiceState::Ok.as_code(),
                summary: val.as_lossy_string(),
                metrics: Vec::new(),
                timestamp_utc: now,
                ttl_sec: None,
            }));
        }

        if check.value_type == Some(ScalarValueType::Bitmask) {
            let bytes = val.as_bytes().unwrap_or(&[]);
            let mut worst = ServiceState::Ok;
            let mut active_labels = Vec::new();
            for rule in &check.bitmask_rules {
                let byte_idx = usize::from(rule.bit / 8);
                let bit_mask = 0x80u8 >> (rule.bit % 8);
                if bytes.get(byte_idx).is_some_and(|b| (b & bit_mask) != 0) {
                    active_labels.push(rule.label.clone());
                    worst = max_state(worst, rule.state.as_service_state());
                }
            }
            let summary = if active_labels.is_empty() {
                "No alerts".to_string()
            } else {
                active_labels.join(", ")
            };
            return Ok(Some(CheckResult {
                host_id: host_id.to_string(),
                service_name: Some(service_name),
                state: worst.as_code(),
                summary,
                metrics: Vec::new(),
                timestamp_utc: now,
                ttl_sec: None,
            }));
        }

        if let Some(ref enum_spec) = check.state_from_enum {
            let code = val.as_i64().unwrap_or(-1);
            let mapped = enum_spec
                .map
                .get(&code)
                .copied()
                .unwrap_or(enum_spec.default)
                .as_service_state();
            let summary = format!("{service_name}: state code {code} ({mapped:?})");
            return Ok(Some(CheckResult {
                host_id: host_id.to_string(),
                service_name: Some(service_name),
                state: mapped.as_code(),
                summary,
                metrics: Vec::new(),
                timestamp_utc: now,
                ttl_sec: None,
            }));
        }

        let Some(mut num) = val.as_f64() else {
            return Ok(Some(CheckResult {
                host_id: host_id.to_string(),
                service_name: Some(service_name),
                state: ServiceState::Unknown.as_code(),
                summary: format!("Non-numeric scalar response: {}", val.as_lossy_string()),
                metrics: Vec::new(),
                timestamp_utc: now,
                ttl_sec: None,
            }));
        };

        if check.value_type == Some(ScalarValueType::TimeticksSec) {
            num /= 100.0;
        }
        if let Some(scale) = check.scale {
            num *= scale;
        }

        Ok(Some(build_numeric_check(
            host_id,
            &service_name,
            num,
            check,
            now,
        )))
    }

    async fn eval_table_aggregate(
        &self,
        host_id: &str,
        target: &SnmpTarget,
        check: &SnmpCheckSpec,
        now: DateTime<Utc>,
    ) -> Result<Option<CheckResult>, SnmpError> {
        let service_name = check
            .service_name
            .clone()
            .unwrap_or_else(|| check.id.clone());
        let oid_str = check.oid.as_deref().ok_or_else(|| {
            SnmpError::YamlParse(format!("table_aggregate '{}' missing oid", check.id))
        })?;
        let base = Oid::from_str(oid_str)?;
        let rows = self.transport.walk_subtree(target, &base).await?;
        let vals: Vec<f64> = rows.iter().filter_map(|vb| vb.value.as_f64()).collect();

        if vals.is_empty() {
            if check.optional {
                return Ok(None);
            }
            return Ok(Some(CheckResult {
                host_id: host_id.to_string(),
                service_name: Some(service_name),
                state: ServiceState::Unknown.as_code(),
                summary: format!("Empty SNMP table {base}"),
                metrics: Vec::new(),
                timestamp_utc: now,
                ttl_sec: None,
            }));
        }

        let agg = match check.aggregate.unwrap_or(AggregateOp::Avg) {
            AggregateOp::Avg => vals.iter().sum::<f64>() / vals.len() as f64,
            AggregateOp::Max => vals.iter().copied().fold(f64::NEG_INFINITY, f64::max),
            AggregateOp::Min => vals.iter().copied().fold(f64::INFINITY, f64::min),
            AggregateOp::Sum => vals.iter().sum::<f64>(),
        };

        Ok(Some(build_numeric_check(
            host_id,
            &service_name,
            agg,
            check,
            now,
        )))
    }

    async fn eval_table_ratio(
        &self,
        host_id: &str,
        target: &SnmpTarget,
        check: &SnmpCheckSpec,
        now: DateTime<Utc>,
    ) -> Result<Option<CheckResult>, SnmpError> {
        let service_name = check
            .service_name
            .clone()
            .unwrap_or_else(|| check.id.clone());
        let name_oid = Oid::from_str(check.name_oid.as_deref().ok_or_else(|| {
            SnmpError::YamlParse(format!("table_ratio '{}' missing name_oid", check.id))
        })?)?;
        let used_oid = Oid::from_str(check.used_oid.as_deref().ok_or_else(|| {
            SnmpError::YamlParse(format!("table_ratio '{}' missing used_oid", check.id))
        })?)?;
        let total_oid = Oid::from_str(check.total_oid.as_deref().ok_or_else(|| {
            SnmpError::YamlParse(format!("table_ratio '{}' missing total_oid", check.id))
        })?)?;

        let regex_pat = check.match_name_regex.as_deref().unwrap_or(".*");
        let re = compile_regex(regex_pat)?;

        let names = self.transport.walk_subtree(target, &name_oid).await?;
        let used_rows = self.transport.walk_subtree(target, &used_oid).await?;
        let total_rows = self.transport.walk_subtree(target, &total_oid).await?;

        let used_map = index_by_suffix(&used_oid, &used_rows);
        let total_map = index_by_suffix(&total_oid, &total_rows);

        for vb in names {
            let Some(idx) = vb.oid.suffix_after(&name_oid) else {
                continue;
            };
            let label = vb.value.as_lossy_string();
            if !re.is_match(&label) {
                continue;
            }
            let Some(used) = used_map.get(&idx).and_then(SnmpValue::as_f64) else {
                continue;
            };
            let Some(total) = total_map.get(&idx).and_then(SnmpValue::as_f64) else {
                continue;
            };
            if total <= 0.0 {
                continue;
            }
            let pct = (used / total) * 100.0;
            return Ok(Some(build_numeric_check(
                host_id,
                &service_name,
                pct,
                check,
                now,
            )));
        }

        if check.optional {
            return Ok(None);
        }

        Ok(Some(CheckResult {
            host_id: host_id.to_string(),
            service_name: Some(service_name),
            state: ServiceState::Unknown.as_code(),
            summary: format!("No storage row matching /{regex_pat}/"),
            metrics: Vec::new(),
            timestamp_utc: now,
            ttl_sec: None,
        }))
    }

    async fn eval_table(
        &self,
        host_id: &str,
        target: &SnmpTarget,
        check: &SnmpCheckSpec,
        now: DateTime<Utc>,
    ) -> Result<Vec<CheckResult>, SnmpError> {
        let mut rows_by_idx: BTreeMap<String, HashMap<String, SnmpValue>> = BTreeMap::new();

        for (col_name, col_oid_str) in &check.columns {
            let col_oid = Oid::from_str(col_oid_str)?;
            let vbs = self.transport.walk_subtree(target, &col_oid).await?;
            for vb in vbs {
                if let Some(idx) = vb.oid.suffix_after(&col_oid) {
                    rows_by_idx
                        .entry(idx)
                        .or_default()
                        .insert(col_name.clone(), vb.value);
                }
            }
        }

        if rows_by_idx.is_empty() {
            return Ok(Vec::new());
        }

        let exclude_re = match check
            .filters
            .as_ref()
            .and_then(|f| f.exclude_name_regex.as_deref())
        {
            Some(pat) => Some(compile_regex(pat)?),
            None => None,
        };

        let mut results = Vec::new();
        for (idx, row) in rows_by_idx {
            if let Some(ref filters) = check.filters {
                if filters.exclude_if_admin_down
                    && let Some(admin) = row.get("admin_status").and_then(SnmpValue::as_i64)
                    && admin != 1
                {
                    continue;
                }
                if let Some(ref re) = exclude_re
                    && let Some(name_val) = row.get("name")
                    && re.is_match(&name_val.as_lossy_string())
                {
                    continue;
                }
                if let Some(ref inc) = filters.include_only_values {
                    let matches = row
                        .get(&inc.column)
                        .and_then(SnmpValue::as_i64)
                        .is_some_and(|v| inc.values.contains(&v));
                    if !matches {
                        continue;
                    }
                }
            }

            let row_name = row
                .get("name")
                .map(SnmpValue::as_lossy_string)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| idx.clone());

            let service_name = check
                .service_name_template
                .as_deref()
                .map(|tpl| tpl.replace("{{name}}", &row_name).replace("{{index}}", &idx))
                .or_else(|| check.service_name.clone())
                .unwrap_or_else(|| format!("{}_{}", check.id, idx));

            if check.printer_supply_mode {
                if let Some(res) =
                    eval_printer_supply_row(host_id, &service_name, &row, check, now)
                {
                    results.push(res);
                }
                continue;
            }

            let mut state = ServiceState::Ok;
            let mut summary_parts = Vec::new();
            let mut metrics = Vec::new();

            if let Some(ref enum_spec) = check.state_from_enum
                && let Some(ref col) = enum_spec.column
                && let Some(code) = row.get(col).and_then(SnmpValue::as_i64)
            {
                let mapped = enum_spec
                    .map
                    .get(&code)
                    .copied()
                    .unwrap_or(enum_spec.default)
                    .as_service_state();
                state = max_state(state, mapped);
                summary_parts.push(format!("{col}={code} ({mapped:?})"));
            }

            if let Some(ref ratio) = check.computed_ratio
                && let (Some(num), Some(den)) = (
                    row.get(&ratio.numerator).and_then(SnmpValue::as_f64),
                    row.get(&ratio.denominator).and_then(SnmpValue::as_f64),
                )
                && den > 0.0
            {
                let pct = (num / den) * 100.0;
                if let Some(ref th) = ratio.thresholds {
                    state = max_state(state, th.evaluate(pct));
                }
                summary_parts.push(format!(
                    "{}={:.1}{}",
                    ratio.metric_key,
                    pct,
                    ratio.unit.as_deref().unwrap_or("")
                ));
                metrics.push(MetricPoint {
                    key: ratio.metric_key.clone(),
                    value: pct,
                    unit: ratio.unit.clone(),
                    warn: ratio.thresholds.as_ref().and_then(|t| t.warn_above.or(t.warn_below)),
                    crit: ratio.thresholds.as_ref().and_then(|t| t.crit_above.or(t.crit_below)),
                    min: Some(0.0),
                    max: Some(100.0),
                });
            }

            for m_spec in &check.metrics {
                let Some(val) = row.get(&m_spec.column) else {
                    continue;
                };
                let computed = match m_spec.value_type {
                    ScalarValueType::Counter64Rate => val.as_u64().and_then(|c| {
                        self.counter_cache.compute_rate(
                            host_id,
                            &service_name,
                            &m_spec.key,
                            c,
                            now,
                            true,
                            m_spec.multiplier.unwrap_or(1.0),
                        )
                    }),
                    ScalarValueType::Counter32Rate => val.as_u64().and_then(|c| {
                        self.counter_cache.compute_rate(
                            host_id,
                            &service_name,
                            &m_spec.key,
                            c,
                            now,
                            false,
                            m_spec.multiplier.unwrap_or(1.0),
                        )
                    }),
                    _ => val.as_f64().map(|v| v * m_spec.multiplier.unwrap_or(1.0)),
                };

                if let Some(num) = computed {
                    if let Some(ref th) = m_spec.thresholds {
                        state = max_state(state, th.evaluate(num));
                    }
                    summary_parts.push(format!(
                        "{}={:.1}{}",
                        m_spec.key,
                        num,
                        m_spec.unit.as_deref().unwrap_or("")
                    ));
                    metrics.push(MetricPoint {
                        key: m_spec.key.clone(),
                        value: num,
                        unit: m_spec.unit.clone(),
                        warn: m_spec
                            .thresholds
                            .as_ref()
                            .and_then(|t| t.warn_above.or(t.warn_below)),
                        crit: m_spec
                            .thresholds
                            .as_ref()
                            .and_then(|t| t.crit_above.or(t.crit_below)),
                        min: Some(0.0),
                        max: None,
                    });
                }
            }

            let summary = if summary_parts.is_empty() {
                format!("{service_name} {state:?}")
            } else {
                summary_parts.join(", ")
            };

            results.push(CheckResult {
                host_id: host_id.to_string(),
                service_name: Some(service_name),
                state: state.as_code(),
                summary,
                metrics,
                timestamp_utc: now,
                ttl_sec: None,
            });
        }

        Ok(results)
    }
}

fn eval_printer_supply_row(
    host_id: &str,
    service_name: &str,
    row: &HashMap<String, SnmpValue>,
    check: &SnmpCheckSpec,
    now: DateTime<Utc>,
) -> Option<CheckResult> {
    let level = row.get("level").and_then(SnmpValue::as_i64)?;
    let max_cap = row.get("max_cap").and_then(SnmpValue::as_i64).unwrap_or(0);

    match level {
        -3 => Some(CheckResult {
            host_id: host_id.to_string(),
            service_name: Some(service_name.to_string()),
            state: ServiceState::Ok.as_code(),
            summary: "Some remaining (OK)".to_string(),
            metrics: Vec::new(),
            timestamp_utc: now,
            ttl_sec: None,
        }),
        -2 => Some(CheckResult {
            host_id: host_id.to_string(),
            service_name: Some(service_name.to_string()),
            state: ServiceState::Unknown.as_code(),
            summary: "Remaining level unknown".to_string(),
            metrics: Vec::new(),
            timestamp_utc: now,
            ttl_sec: None,
        }),
        -1 => Some(CheckResult {
            host_id: host_id.to_string(),
            service_name: Some(service_name.to_string()),
            state: ServiceState::Ok.as_code(),
            summary: "No capacity restriction".to_string(),
            metrics: Vec::new(),
            timestamp_utc: now,
            ttl_sec: None,
        }),
        n if n >= 0 && max_cap > 0 => {
            let pct = ((n as f64 / max_cap as f64) * 100.0).clamp(0.0, 100.0);
            Some(build_numeric_check(host_id, service_name, pct, check, now))
        }
        _ => None,
    }
}

fn build_numeric_check(
    host_id: &str,
    service_name: &str,
    value: f64,
    check: &SnmpCheckSpec,
    now: DateTime<Utc>,
) -> CheckResult {
    let state = check
        .thresholds
        .as_ref()
        .map_or(ServiceState::Ok, |th| th.evaluate(value));
    let unit = check.unit.as_deref().unwrap_or("");
    let metric_key = check
        .metric_key
        .clone()
        .unwrap_or_else(|| check.id.clone());

    let metrics = vec![MetricPoint {
        key: metric_key.clone(),
        value,
        unit: check.unit.clone(),
        warn: threshold_warn(check.thresholds.as_ref()),
        crit: threshold_crit(check.thresholds.as_ref()),
        min: Some(0.0),
        max: (unit == "%").then_some(100.0),
    }];

    CheckResult {
        host_id: host_id.to_string(),
        service_name: Some(service_name.to_string()),
        state: state.as_code(),
        summary: format!("{service_name}: {value:.1}{unit}"),
        metrics,
        timestamp_utc: now,
        ttl_sec: None,
    }
}

fn threshold_warn(th: Option<&ThresholdSpec>) -> Option<f64> {
    th.and_then(|t| t.warn_above.or(t.warn_below))
}

fn threshold_crit(th: Option<&ThresholdSpec>) -> Option<f64> {
    th.and_then(|t| t.crit_above.or(t.crit_below))
}

fn max_state(a: ServiceState, b: ServiceState) -> ServiceState {
    fn rank(s: ServiceState) -> u8 {
        match s {
            ServiceState::Ok => 0,
            ServiceState::Pending => 1,
            ServiceState::Unknown => 2,
            ServiceState::Warn => 3,
            ServiceState::Crit => 4,
        }
    }
    if rank(b) > rank(a) { b } else { a }
}

fn index_by_suffix(base: &Oid, vbs: &[pdu::VarBind]) -> HashMap<String, SnmpValue> {
    let mut map = HashMap::new();
    for vb in vbs {
        if let Some(idx) = vb.oid.suffix_after(base) {
            map.insert(idx, vb.value.clone());
        }
    }
    map
}

fn compile_regex(pattern: &str) -> Result<Regex, SnmpError> {
    Regex::new(pattern).map_err(|e| SnmpError::InvalidRegex(pattern.to_string(), e.to_string()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::client::{SnmpCredentials, UdpSnmpTransport};
    use crate::pdu::{
        PDU_GET_BULK_REQUEST, PDU_GET_REQUEST, PDU_GET_RESPONSE, SnmpAuthProtocol,
        SnmpPrivProtocol, TAG_COUNTER64, TAG_OCTET_STRING, TAG_SEQUENCE,
        V3SecurityParams, VarBind, decode_tlv, decode_v3_packet, encode_integer, encode_oid,
        encode_tlv, encode_unsigned_tlv, encode_v2c_request, encode_v3_request,
    };
    use crate::template::load_templates_from_dir;
    use chrono::Duration as ChronoDuration;
    use dashmap::DashMap;
    use std::path::Path;
    use std::time::Duration;
    use tokio::net::UdpSocket;

    struct MockSnmpTransport {
        scalars: DashMap<Oid, SnmpValue>,
        trees: DashMap<Oid, Vec<VarBind>>,
    }

    impl MockSnmpTransport {
        fn new() -> Self {
            Self {
                scalars: DashMap::new(),
                trees: DashMap::new(),
            }
        }
        fn set_scalar(&self, oid: &str, val: SnmpValue) {
            self.scalars.insert(Oid::from_str(oid).unwrap(), val);
        }
        fn set_tree(&self, base: &str, rows: Vec<(&str, SnmpValue)>) {
            let base_oid = Oid::from_str(base).unwrap();
            let vbs = rows
                .into_iter()
                .map(|(oid, value)| VarBind {
                    oid: Oid::from_str(oid).unwrap(),
                    value,
                })
                .collect();
            self.trees.insert(base_oid, vbs);
        }
    }

    impl SnmpTransport for MockSnmpTransport {
        async fn get_scalar(
            &self,
            _target: &SnmpTarget,
            oid: &Oid,
        ) -> Result<Option<SnmpValue>, SnmpError> {
            Ok(self.scalars.get(oid).map(|v| v.clone()))
        }

        async fn walk_subtree(
            &self,
            _target: &SnmpTarget,
            base_oid: &Oid,
        ) -> Result<Vec<VarBind>, SnmpError> {
            Ok(self
                .trees
                .get(base_oid)
                .map(|v| v.clone())
                .unwrap_or_default())
        }
    }

    fn dummy_target() -> SnmpTarget {
        SnmpTarget {
            addr: "127.0.0.1:161".parse().unwrap(),
            credentials: SnmpCredentials::V2c {
                community: "public".to_string(),
            },
            timeout: Duration::from_secs(2),
            max_repetitions: 16,
        }
    }

    #[tokio::test]
    async fn parses_all_five_real_snmp_yaml_templates() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates/snmp");
        let templates = load_templates_from_dir(&dir).await.expect("load templates");

        assert_eq!(templates.len(), 5);
        for id in [
            "mikrotik",
            "printer-generic",
            "ruijie-ap-rap2250e",
            "ruijie-eg",
            "ruijie-switch-poe",
        ] {
            assert!(templates.contains_key(id), "missing template {id}");
        }

        let mt = &templates["mikrotik"];
        assert_eq!(mt.vendor, "mikrotik");
        assert_eq!(mt.checks.len(), 7);
        assert!(mt.checks[3].optional);

        let prn = &templates["printer-generic"];
        assert_eq!(prn.checks[1].bitmask_rules.len(), 8);
        assert!(prn.checks[3].printer_supply_mode);

        let poe = &templates["ruijie-switch-poe"];
        assert!(poe.checks[3].computed_ratio.is_some());
    }

    #[test]
    fn snmpv2c_and_snmpv3_auth_priv_packets_roundtrip_and_detect_tamper() {
        let oid = Oid::from_str("1.3.6.1.2.1.1.3.0").unwrap();
        let v2_req = encode_v2c_request("public", PDU_GET_REQUEST, 42, 0, std::slice::from_ref(&oid));
        assert!(!v2_req.is_empty());

        let engine_id = [0x80, 0x00, 0x1f, 0x88, 0x01, 0x02, 0x03];
        let v3 = V3SecurityParams {
            username: "noc_admin",
            auth_protocol: SnmpAuthProtocol::Sha256,
            auth_password: "AuthPassword123!",
            priv_protocol: SnmpPrivProtocol::Aes128,
            priv_password: "PrivPassword456!",
            engine_id: &engine_id,
            engine_boots: 7,
            engine_time: 1234,
            salt: 999,
        };

        let mut pkt = encode_v3_request(
            101,
            202,
            PDU_GET_BULK_REQUEST,
            10,
            std::slice::from_ref(&oid),
            &v3,
        )
        .expect("encode v3");
        let dec = decode_v3_packet(&pkt, Some(&v3)).expect("decode v3");
        assert_eq!(dec.msg_id, 101);
        assert_eq!(dec.request_id, 202);
        assert_eq!(dec.varbinds[0].oid, oid);

        // Tamper 1 byte in encrypted/authenticated packet -> HMAC must reject
        let last = pkt.len() - 1;
        pkt[last] ^= 0xff;
        assert!(matches!(
            decode_v3_packet(&pkt, Some(&v3)),
            Err(SnmpError::Auth(_))
        ));
    }

    #[tokio::test]
    async fn udp_transport_loopback_scalar_and_walk() {
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            for _ in 0..3 {
                let Ok((n, peer)) = server_sock.recv_from(&mut buf).await else {
                    break;
                };
                let (_, msg_b, _) = decode_tlv(&buf[..n]).unwrap();
                let (_, _ver, rest) = decode_tlv(msg_b).unwrap();
                let (_, _comm, rest) = decode_tlv(rest).unwrap();
                let (pdu_tag, pdu_b, _) = decode_tlv(rest).unwrap();
                let (_, req_id_b, _) = decode_tlv(pdu_b).unwrap();
                let req_id = crate::pdu::decode_integer(req_id_b).unwrap();

                let mut vbs = Vec::new();
                if pdu_tag == PDU_GET_REQUEST {
                    let mut vb = encode_oid(&Oid::from_str("1.3.6.1.2.1.1.3.0").unwrap());
                    vb.extend_from_slice(&encode_unsigned_tlv(crate::pdu::TAG_TIMETICKS, 60_000));
                    vbs.extend_from_slice(&encode_tlv(TAG_SEQUENCE, &vb));
                } else {
                    // Return 1 row under 1.3.6.1.2.1.25.3.3.1.2.1, then EndOfMibView
                    let mut vb1 = encode_oid(&Oid::from_str("1.3.6.1.2.1.25.3.3.1.2.1").unwrap());
                    vb1.extend_from_slice(&encode_integer(42));
                    vbs.extend_from_slice(&encode_tlv(TAG_SEQUENCE, &vb1));
                    let mut vb2 = encode_oid(&Oid::from_str("1.3.6.1.2.1.25.3.4.0").unwrap());
                    vb2.extend_from_slice(&encode_tlv(crate::pdu::TAG_END_OF_MIB_VIEW, &[]));
                    vbs.extend_from_slice(&encode_tlv(TAG_SEQUENCE, &vb2));
                }

                let mut pdu = encode_integer(req_id);
                pdu.extend_from_slice(&encode_integer(0));
                pdu.extend_from_slice(&encode_integer(0));
                pdu.extend_from_slice(&encode_tlv(TAG_SEQUENCE, &vbs));

                let mut msg = encode_integer(1);
                msg.extend_from_slice(&encode_tlv(TAG_OCTET_STRING, b"public"));
                msg.extend_from_slice(&encode_tlv(PDU_GET_RESPONSE, &pdu));
                let resp = encode_tlv(TAG_SEQUENCE, &msg);
                let _ = server_sock.send_to(&resp, peer).await;
            }
        });

        let transport = UdpSnmpTransport::new();
        let target = SnmpTarget {
            addr: server_addr,
            credentials: SnmpCredentials::V2c {
                community: "public".to_string(),
            },
            timeout: Duration::from_secs(2),
            max_repetitions: 8,
        };

        let scalar = transport
            .get_scalar(&target, &Oid::from_str("1.3.6.1.2.1.1.3.0").unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(scalar, SnmpValue::TimeTicks(60_000));

        let walked = transport
            .walk_subtree(&target, &Oid::from_str("1.3.6.1.2.1.25.3.3.1.2").unwrap())
            .await
            .unwrap();
        assert_eq!(walked.len(), 1);
        assert_eq!(walked[0].value, SnmpValue::Integer(42));
    }

    #[tokio::test]
    async fn poller_evaluates_mikrotik_ruijie_poe_and_printer_templates() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates/snmp");
        let templates = load_templates_from_dir(&dir).await.unwrap();
        let mock = Arc::new(MockSnmpTransport::new());
        let poller = SnmpPoller::new(mock.clone(), 4);
        let target = dummy_target();
        let t0 = Utc::now();

        // --- Test 1: MikroTik ---
        mock.set_scalar("1.3.6.1.2.1.1.3.0", SnmpValue::TimeTicks(15_000)); // 150s -> CRIT (<300s)
        mock.set_tree(
            "1.3.6.1.2.1.25.3.3.1.2",
            vec![
                ("1.3.6.1.2.1.25.3.3.1.2.1", SnmpValue::Integer(30)),
                ("1.3.6.1.2.1.25.3.3.1.2.2", SnmpValue::Integer(50)),
            ],
        );
        mock.set_tree(
            "1.3.6.1.2.1.25.2.3.1.3",
            vec![(
                "1.3.6.1.2.1.25.2.3.1.3.1",
                SnmpValue::OctetString(b"main memory".to_vec()),
            )],
        );
        mock.set_tree(
            "1.3.6.1.2.1.25.2.3.1.6",
            vec![("1.3.6.1.2.1.25.2.3.1.6.1", SnmpValue::Integer(850))],
        );
        mock.set_tree(
            "1.3.6.1.2.1.25.2.3.1.5",
            vec![("1.3.6.1.2.1.25.2.3.1.5.1", SnmpValue::Integer(1000))],
        );
        mock.set_tree(
            "1.3.6.1.2.1.31.1.1.1.1",
            vec![
                (
                    "1.3.6.1.2.1.31.1.1.1.1.1",
                    SnmpValue::OctetString(b"ether1".to_vec()),
                ),
                (
                    "1.3.6.1.2.1.31.1.1.1.1.2",
                    SnmpValue::OctetString(b"lo".to_vec()),
                ),
                (
                    "1.3.6.1.2.1.31.1.1.1.1.3",
                    SnmpValue::OctetString(b"ether3-down".to_vec()),
                ),
            ],
        );
        mock.set_tree(
            "1.3.6.1.2.1.2.2.1.7",
            vec![
                ("1.3.6.1.2.1.2.2.1.7.1", SnmpValue::Integer(1)),
                ("1.3.6.1.2.1.2.2.1.7.2", SnmpValue::Integer(1)),
                ("1.3.6.1.2.1.2.2.1.7.3", SnmpValue::Integer(2)), // admin down -> excluded
            ],
        );
        mock.set_tree(
            "1.3.6.1.2.1.2.2.1.8",
            vec![
                ("1.3.6.1.2.1.2.2.1.8.1", SnmpValue::Integer(1)), // UP
                ("1.3.6.1.2.1.2.2.1.8.2", SnmpValue::Integer(1)),
                ("1.3.6.1.2.1.2.2.1.8.3", SnmpValue::Integer(2)),
            ],
        );
        mock.set_tree(
            "1.3.6.1.2.1.31.1.1.1.6",
            vec![("1.3.6.1.2.1.31.1.1.1.6.1", SnmpValue::Counter64(1_000))],
        );

        let mt_res1 = poller
            .poll_host("mt-1", &target, &templates["mikrotik"], t0)
            .await
            .unwrap();
        let uptime = mt_res1
            .iter()
            .find(|r| r.service_name.as_deref() == Some("Uptime"))
            .unwrap();
        assert_eq!(uptime.state, ServiceState::Crit.as_code());
        let cpu = mt_res1
            .iter()
            .find(|r| r.service_name.as_deref() == Some("CPU_Utilization"))
            .unwrap();
        assert_eq!(cpu.metrics[0].value, 40.0);
        let mem = mt_res1
            .iter()
            .find(|r| r.service_name.as_deref() == Some("Memory_Usage"))
            .unwrap();
        assert_eq!(mem.state, ServiceState::Warn.as_code());
        // Only ether1 exists (lo excluded by regex, ether3-down excluded by admin_down)
        assert!(mt_res1.iter().any(|r| r.service_name.as_deref() == Some("Interface_ether1")));
        assert!(!mt_res1.iter().any(|r| r.service_name.as_deref() == Some("Interface_lo")));
        assert!(!mt_res1.iter().any(|r| r.service_name.as_deref() == Some("Interface_ether3-down")));

        // Second poll 10s later yields in_bps rate = (11_000 - 1_000) * 8 / 10 = 8000 bps
        let _ = TAG_COUNTER64;
        mock.set_tree(
            "1.3.6.1.2.1.31.1.1.1.6",
            vec![("1.3.6.1.2.1.31.1.1.1.6.1", SnmpValue::Counter64(11_000))],
        );
        let mt_res2 = poller
            .poll_host(
                "mt-1",
                &target,
                &templates["mikrotik"],
                t0 + ChronoDuration::seconds(10),
            )
            .await
            .unwrap();
        let if1 = mt_res2
            .iter()
            .find(|r| r.service_name.as_deref() == Some("Interface_ether1"))
            .unwrap();
        assert!((if1.metrics[0].value - 8000.0).abs() < 1e-6);

        // --- Test 2: Ruijie PoE Switch ---
        mock.set_tree(
            "1.3.6.1.2.1.105.1.3.1.1.2",
            vec![("1.3.6.1.2.1.105.1.3.1.1.2.1", SnmpValue::Integer(200))],
        );
        mock.set_tree(
            "1.3.6.1.2.1.105.1.3.1.1.3",
            vec![("1.3.6.1.2.1.105.1.3.1.1.3.1", SnmpValue::Integer(1))],
        );
        mock.set_tree(
            "1.3.6.1.2.1.105.1.3.1.1.4",
            vec![("1.3.6.1.2.1.105.1.3.1.1.4.1", SnmpValue::Integer(170))], // 85% -> WARN
        );
        mock.set_tree(
            "1.3.6.1.2.1.105.1.1.1.3",
            vec![
                ("1.3.6.1.2.1.105.1.1.1.3.1.5", SnmpValue::Integer(1)),
                ("1.3.6.1.2.1.105.1.1.1.3.1.6", SnmpValue::Integer(2)), // disabled -> filtered out
            ],
        );
        mock.set_tree(
            "1.3.6.1.2.1.105.1.1.1.6",
            vec![
                ("1.3.6.1.2.1.105.1.1.1.6.1.5", SnmpValue::Integer(4)), // fault -> CRIT
                ("1.3.6.1.2.1.105.1.1.1.6.1.6", SnmpValue::Integer(1)),
            ],
        );
        let poe_res = poller
            .poll_host("sw-poe", &target, &templates["ruijie-switch-poe"], t0)
            .await
            .unwrap();
        let budget = poe_res
            .iter()
            .find(|r| r.service_name.as_deref() == Some("PoE_Budget_Unit_1"))
            .unwrap();
        assert_eq!(budget.state, ServiceState::Warn.as_code());
        let port5 = poe_res
            .iter()
            .find(|r| r.service_name.as_deref() == Some("PoE_Port_1.5"))
            .unwrap();
        assert_eq!(port5.state, ServiceState::Crit.as_code());
        assert!(!poe_res.iter().any(|r| r.service_name.as_deref() == Some("PoE_Port_1.6")));

        // --- Test 3: Network Printer (Bitmask + RFC 3805 Supplies) ---
        mock.set_scalar("1.3.6.1.2.1.25.3.5.1.1.1", SnmpValue::Integer(3)); // idle -> OK
        // Bit 2 (Low Toner = 0x20) | Bit 5 (Paper Jam = 0x04) = 0x24
        mock.set_scalar(
            "1.3.6.1.2.1.25.3.5.1.2.1",
            SnmpValue::OctetString(vec![0x24]),
        );
        mock.set_tree(
            "1.3.6.1.2.1.43.11.1.1.6",
            vec![
                (
                    "1.3.6.1.2.1.43.11.1.1.6.1.1",
                    SnmpValue::OctetString(b"Black Toner".to_vec()),
                ),
                (
                    "1.3.6.1.2.1.43.11.1.1.6.1.2",
                    SnmpValue::OctetString(b"Cyan Toner".to_vec()),
                ),
            ],
        );
        mock.set_tree(
            "1.3.6.1.2.1.43.11.1.1.8",
            vec![
                ("1.3.6.1.2.1.43.11.1.1.8.1.1", SnmpValue::Integer(1000)),
                ("1.3.6.1.2.1.43.11.1.1.8.1.2", SnmpValue::Integer(1000)),
            ],
        );
        mock.set_tree(
            "1.3.6.1.2.1.43.11.1.1.9",
            vec![
                ("1.3.6.1.2.1.43.11.1.1.9.1.1", SnmpValue::Integer(20)), // 2% -> CRIT
                ("1.3.6.1.2.1.43.11.1.1.9.1.2", SnmpValue::Integer(-3)), // some remaining -> OK
            ],
        );

        let prn_res = poller
            .poll_host("prn-1", &target, &templates["printer-generic"], t0)
            .await
            .unwrap();
        let alerts = prn_res
            .iter()
            .find(|r| r.service_name.as_deref() == Some("Printer_Alerts"))
            .unwrap();
        assert_eq!(alerts.state, ServiceState::Crit.as_code());
        assert!(alerts.summary.contains("Low Toner"));
        assert!(alerts.summary.contains("Paper Jam"));

        let black = prn_res
            .iter()
            .find(|r| r.service_name.as_deref() == Some("Supply_Black Toner"))
            .unwrap();
        assert_eq!(black.state, ServiceState::Crit.as_code());
        assert!((black.metrics[0].value - 2.0).abs() < 1e-6);

        let cyan = prn_res
            .iter()
            .find(|r| r.service_name.as_deref() == Some("Supply_Cyan Toner"))
            .unwrap();
        assert_eq!(cyan.state, ServiceState::Ok.as_code());
    }
}
