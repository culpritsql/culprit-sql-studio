//! SQL Server optimizer gateway samples and the observed request they can qualify.
pub mod focus;
pub mod reads;
pub mod snapshot;
use super::{asked_texts::AskedTexts, participant::RequestObservation};
use crate::activity::reads::held::blocking::RecordedWork;
use crate::row::{NativeRow, boolean, invalid_data, signed_integer, text};
use culprit_model::identity::FocusedRequestMembership;
use culprit_model::{
    ActivityScopeBasis, Error, MeasurementScope, NativeIdentity, Result, SharedResourceIdentity,
    native_counters::{CounterNature, CounterUnit, MeasurementValue, NativeCounterSample, NativeCounterSet},
    plan::digest,
    policy_values::SignalScope,
    resources::{Signal, SignalUnit},
    time::{ResetMarker, canonical_time},
};
use culprit_protocol::{CollectionStop, NativeReadContext, SourcePartition, request_work::NativeRequestOrigin};

pub mod report;

pub struct CompilerLookup {
    pub origin: NativeRequestOrigin,
    pub epoch: String,
    pub query_hash: Option<String>,
    pub shared: Option<(SharedResourceIdentity, SourcePartition)>,
    /// What the poll had recorded of everybody who waited to compile. `None` if nobody asks for their texts.
    pub ran: Option<Vec<RecordedWork>>,
}

pub struct CompilerRead {
    pub context: NativeReadContext,
    pub membership: FocusedRequestMembership,
    pub waiter: Option<CompilerWaiterObservation<crate::activity::MssqlActivityPoint>>,
    pub gateways: Vec<GatewaySample>,
    pub gateway_failure: Option<Error>,
    /// What those who waited had run. `None` if nobody asked.
    pub texts: Option<AskedTexts>,
}

impl CompilerRead {
    pub fn is_complete_scope(&self) -> bool {
        self.membership == FocusedRequestMembership::Observed && self.gateway_failure.is_none()
    }
}

impl<N: culprit_protocol::activity::NativeSessionDetails, L: culprit_protocol::activity::ActivityLock>
    CompilationWaitRequest for culprit_protocol::activity::RequestPoint<N, L>
{
    fn waiting_for_compilation(&self) -> bool {
        use culprit_protocol::activity::ActivityWaitClass;
        self.wait.as_ref().is_some_and(|wait| wait.class == Some(ActivityWaitClass::CompilationAdmission))
    }
}

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

/// A focused read can report one waiter and a set of independently observed compiler gateways.
#[derive(Default)]
pub struct CompilerParticipants {
    waiter: bool,
    gateways: BTreeSet<NativeIdentity>,
    repeated: bool,
}

impl CompilerParticipants {
    pub fn record_waiter(&mut self) {
        self.repeated |= self.waiter;
        self.waiter = true;
    }

    pub fn record_gateway(&mut self, identity: &NativeIdentity) {
        self.repeated |= !self.gateways.insert(identity.clone());
    }

    pub fn matches(&self, expects_waiter: bool, gateways: &[NativeIdentity]) -> bool {
        !self.repeated
            && self.waiter == expects_waiter
            && self.gateways.len() == gateways.len()
            && self.gateways.iter().all(|identity| gateways.contains(identity))
    }
}

pub trait CompilationWaitRequest: RequestObservation {
    fn waiting_for_compilation(&self) -> bool;
}

pub const MAX_COMPILER_GATEWAYS: usize = 512;
pub const MAX_FOCUSED_COMPILER_GATEWAYS: usize = 63;
pub const GATEWAY_OBJECT: &str = "sys.dm_exec_query_optimizer_memory_gateways";

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CompilerWaiterObservation<Request> {
    pub observed_at: String,
    /// Affected participant only. Its statement did not acquire another compiler's memory.
    pub request: Request,
}

impl<Request: CompilationWaitRequest> CompilerWaiterObservation<Request> {
    pub fn is_valid(&self) -> bool {
        canonical_time(&self.observed_at).is_ok()
            && self.request.is_valid()
            && self.request.key().request.is_some()
            && self.request.scope() == ActivityScopeBasis::RequestDatabase
            && self.request.waiting_for_compilation()
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        serde_json::to_vec(&("compiler-waiter-v1", self.request.key()))
            .map(|bytes| digest(&bytes))
            .map_err(|_| culprit_model::locate_error!(invalid()))
    }
}

/// Interpretation of the exact source-issued native schema, not a heuristic over generic counter names.
pub struct CompilerGatewayFacts<'a> {
    pub identity: &'a NativeIdentity,
    pub resource_pool_id: &'a str,
    pub maximum_compilers: u64,
    pub active_compilers: u64,
    pub waiting_compilers: u64,
    /// None preserves native -1: passing this gate is not required.
    pub threshold_bytes: Option<u64>,
    pub threshold_factor: u64,
    pub required: bool,
}

impl<'a> CompilerGatewayFacts<'a> {
    pub fn from_counters(counters: &'a NativeCounterSet) -> Result<Self> {
        if !counters.is_valid()
            || counters.scope != MeasurementScope::Server
            || counters.identity.qualifiers.len() != 2
            || counters.identity.qualifiers.get("native_object").map(String::as_str) != Some(GATEWAY_OBJECT)
            || counters.identity.qualifiers.get("resource_pool_id").and_then(|value| canonical_counter(value)).is_none()
            || counters.properties.len() != 3
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let threshold = counters.properties.get("threshold").ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let threshold_bytes = if threshold == "-1" {
            None
        } else {
            Some(canonical_counter(threshold).ok_or_else(|| culprit_model::locate_error!(invalid()))?)
        };
        let required = match counters.properties.get("is_active").map(String::as_str) {
            Some("0") => false,
            Some("1") => true,
            _ => return Err(culprit_model::locate_error!(invalid())),
        };
        let expected = 3 + usize::from(threshold_bytes.is_some());
        if counters.counters.len() != expected {
            return Err(culprit_model::locate_error!(invalid()));
        }
        let facts = Self {
            identity: &counters.identity,
            resource_pool_id: counters
                .identity
                .qualifiers
                .get("resource_pool_id")
                .ok_or_else(|| culprit_model::locate_error!(invalid()))?,
            maximum_compilers: scalar(counters, "maximum-compilers", "max_count", CounterUnit::Count)?,
            active_compilers: scalar(counters, "active-compilers", "active_count", CounterUnit::Count)?,
            waiting_compilers: scalar(counters, "waiting-compilers", "waiter_count", CounterUnit::Count)?,
            threshold_bytes,
            threshold_factor: counters
                .properties
                .get("threshold_factor")
                .and_then(|value| canonical_counter(value))
                .ok_or_else(|| culprit_model::locate_error!(invalid()))?,
            required,
        };
        if let Some(threshold) = threshold_bytes
            && scalar(counters, "admission-threshold-bytes", "threshold", CounterUnit::Bytes)? != threshold
        {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(facts)
    }
}

fn scalar(counters: &NativeCounterSet, key: &str, native_name: &str, unit: CounterUnit) -> Result<u64> {
    let sample = counters
        .counters
        .iter()
        .find(|sample| sample.key == key)
        .ok_or_else(|| culprit_model::locate_error!(invalid()))?;
    if sample.nature != CounterNature::Gauge
        || sample.unit != unit
        || sample.scope != MeasurementScope::Server
        || sample.reset != ResetMarker::Unknown
        || sample.native_object != GATEWAY_OBJECT
        || sample.native_name != native_name
        || sample.native_instance.is_some()
        || sample.native_type.is_some()
    {
        return Err(culprit_model::locate_error!(invalid()));
    }
    let MeasurementValue::Integer(value) = &sample.value else { return Err(culprit_model::locate_error!(invalid())) };
    Ok(value.get())
}

fn canonical_counter(value: &str) -> Option<u64> {
    culprit_model::Counter::parse(value).ok().map(culprit_model::Counter::get)
}

pub const GATEWAY_SQL: &str = r#"SELECT /* culprit */ TOP (@P1)
 pool_id,name,max_count,active_count,waiter_count,threshold_factor,threshold,is_active
 FROM sys.dm_exec_query_optimizer_memory_gateways ORDER BY pool_id,name OPTION(MAXDOP 1)"#;

pub struct GatewaySample {
    key: String,
    counters: NativeCounterSet,
}

impl GatewaySample {
    pub fn identity(&self) -> &NativeIdentity {
        &self.counters.identity
    }

    pub fn into_parts(self) -> (String, NativeCounterSet) {
        (self.key, self.counters)
    }
}

pub struct Gateway {
    pool_id: u64,
    name: String,
    maximum: u64,
    active: u64,
    waiting: u64,
    threshold_factor: u64,
    threshold: i64,
    enabled: bool,
}

impl Gateway {
    fn decode(row: &NativeRow) -> Result<Self> {
        let sample = Self {
            pool_id: crate::row::code(row, "pool_id")?,
            name: text(row, "name")?,
            maximum: crate::row::code(row, "max_count")?,
            active: crate::row::code(row, "active_count")?,
            waiting: crate::row::code(row, "waiter_count")?,
            threshold_factor: crate::row::code(row, "threshold_factor")?,
            threshold: signed_integer(row, "threshold")?,
            enabled: boolean(row, "is_active")?,
        };
        if sample.threshold < -1 || !sample.counters().is_valid() {
            return Err(invalid_data());
        }
        Ok(sample)
    }

    pub fn counters(&self) -> NativeCounterSet {
        let mut counters = [
            ("maximum-compilers", "max_count", self.maximum),
            ("active-compilers", "active_count", self.active),
            ("waiting-compilers", "waiter_count", self.waiting),
        ]
        .into_iter()
        .map(|(key, name, value)| {
            NativeCounterSample::gauge(key, value, CounterUnit::Count, MeasurementScope::Server, GATEWAY_OBJECT, name)
        })
        .collect::<Vec<_>>();
        if self.threshold >= 0 {
            counters.push(NativeCounterSample::gauge(
                "admission-threshold-bytes",
                self.threshold as u64,
                CounterUnit::Bytes,
                MeasurementScope::Server,
                GATEWAY_OBJECT,
                "threshold",
            ));
        }
        NativeCounterSet {
            ratios: Vec::new(),
            ratio_gaps: Vec::new(),
            identity: NativeIdentity {
                id: self.name.clone(),
                qualifiers: [
                    ("native_object".into(), GATEWAY_OBJECT.into()),
                    ("resource_pool_id".into(), self.pool_id.to_string()),
                ]
                .into(),
            },
            scope: MeasurementScope::Server,
            counters,
            // -1 bypasses admission. The factor is bytes for the small gate and a divisor for larger gates;
            // preserving the native policy avoids pretending that every factor is a memory allocation.
            properties: [
                ("threshold".into(), self.threshold.to_string()),
                ("threshold_factor".into(), self.threshold_factor.to_string()),
                ("is_active".into(), u8::from(self.enabled).to_string()),
            ]
            .into(),
        }
    }

    pub fn sample(&self) -> Result<GatewaySample> {
        let counters = self.counters();
        Ok(GatewaySample { key: counters.key()?, counters })
    }

    pub fn waiting_signal(&self) -> Result<Option<Signal>> {
        if self.waiting == 0 {
            return Ok(None);
        }
        Ok(Some(Signal {
            measurement_scope: Some(MeasurementScope::Server),
            healthy: Some(
                culprit_model::message!(
                    "provider.mssql.signal.compiler_gateway.context",
                    active = culprit_model::i18n::MessageValue::Count(self.active as f64),
                    maximum = culprit_model::i18n::MessageValue::Count(self.maximum as f64)
                )
                .into(),
            ),
            ..Signal::new(
                &format!("compiler-gateway:{}", self.counters().key()?),
                culprit_model::message!(
                    "provider.mssql.signal.compiler_gateway",
                    gate = &self.name,
                    pool = self.pool_id.to_string()
                ),
                self.waiting as f64,
                SignalUnit::Count,
                SignalScope::Now,
            )
        }))
    }
}

pub fn decode_gateways<'a>(rows: impl IntoIterator<Item = &'a NativeRow>) -> Result<Vec<Gateway>> {
    let samples = rows.into_iter().map(Gateway::decode).collect::<Result<Vec<_>>>()?;
    let mut identities = BTreeSet::new();
    if samples.iter().any(|sample| !identities.insert((sample.pool_id, sample.name.as_str()))) {
        return Err(invalid_data());
    }
    Ok(samples)
}

pub const fn gateways_available(major: Option<u32>, azure_database: bool) -> bool {
    matches!(major, Some(13..)) || azure_database
}

/// Focused compiler-admission snapshots carry one record per gateway plus the observed waiter when present.
pub fn validates_focused_admission_header(
    records: u32,
    gateway_count: usize,
    waiter_observed: bool,
    snapshot_from: &str,
    snapshot_until: &str,
    result_from: &str,
    result_until: &str,
) -> bool {
    records as usize == gateway_count + usize::from(waiter_observed)
        && snapshot_from == result_from
        && snapshot_until == result_until
}

/// Shared compiler-gateway investigations carry no database writability requirement.
pub const fn investigation_database_writable(
    is_shared_target: bool,
    focus_writable: Option<bool>,
) -> Option<Option<bool>> {
    if is_shared_target { None } else { Some(focus_writable) }
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod participant_tests {
    use super::{CompilerParticipants, NativeIdentity};

    #[test]
    fn only_the_recorded_waiter_and_distinct_gateway_set_match() {
        let first = NativeIdentity::new("first");
        let second = NativeIdentity::new("second");
        let mut read = CompilerParticipants::default();
        assert!(read.matches(false, &[]));
        read.record_waiter();
        read.record_gateway(&first);
        read.record_gateway(&second);
        assert!(read.matches(true, &[second.clone(), first.clone()]));
        assert!(!read.matches(true, &[first.clone(), first.clone()]));
        read.record_gateway(&first);
        assert!(!read.matches(true, &[first, second]));
        let mut waiters = CompilerParticipants::default();
        waiters.record_waiter();
        waiters.record_waiter();
        assert!(!waiters.matches(true, &[]));
    }

    #[test]
    fn focused_admission_header_counts_gateways_plus_observed_waiter_and_exact_bounds() {
        let from = "2026-01-01T00:00:00Z";
        let until = "2026-01-01T00:01:00Z";
        assert!(super::validates_focused_admission_header(3, 2, true, from, until, from, until));
        assert!(super::validates_focused_admission_header(2, 2, false, from, until, from, until));
        assert!(!super::validates_focused_admission_header(2, 2, true, from, until, from, until));
        assert!(!super::validates_focused_admission_header(3, 2, false, from, until, from, until));
        assert!(!super::validates_focused_admission_header(3, 2, true, until, until, from, until));
        assert!(!super::validates_focused_admission_header(3, 2, true, from, from, from, until));
    }

    #[test]
    fn compiler_investigation_database_writability_omits_shared_targets() {
        assert_eq!(super::investigation_database_writable(true, Some(true)), None);
        assert_eq!(super::investigation_database_writable(true, None), None);
        assert_eq!(super::investigation_database_writable(false, Some(true)), Some(Some(true)));
        assert_eq!(super::investigation_database_writable(false, Some(false)), Some(Some(false)));
        assert_eq!(super::investigation_database_writable(false, None), Some(None));
    }

    #[test]
    fn compiler_read_complete_scope_requires_observed_membership_and_no_gateway_failure() {
        use super::{CompilerRead, Error, FocusedRequestMembership, NativeReadContext};
        use culprit_model::{DatabaseIdentity, ErrorCode};
        use culprit_protocol::SourcePartition;

        let read = |membership, gateway_failure| CompilerRead {
            context: NativeReadContext {
                target: DatabaseIdentity::server(crate::ID, "shop", "sql.internal", 1433, None).into(),
                partition: SourcePartition::Target,
                database_writable: Some(true),
                observed_from: "2026-01-01T00:00:00Z".into(),
                observed_until: "2026-01-01T00:00:01Z".into(),
            },
            membership,
            waiter: None,
            gateways: Vec::new(),
            gateway_failure,
            texts: None,
        };

        assert!(read(FocusedRequestMembership::Observed, None).is_complete_scope());
        let denied = read(FocusedRequestMembership::Observed, Some(Error::new(ErrorCode::PermissionDenied, "denied")));
        assert!(!denied.is_complete_scope());
        let coverage = denied.coverage().unwrap();
        assert_eq!(coverage.records, 0);
        assert!(!coverage.complete_scope);
        assert_eq!(coverage.error_code, Some(ErrorCode::PermissionDenied));
        assert_eq!(coverage.stopped, Some(super::CollectionStop::SourceUnavailable));
        assert!(!read(FocusedRequestMembership::NotObserved, None).is_complete_scope());
        assert!(!read(FocusedRequestMembership::Unavailable, None).is_complete_scope());
    }
}

#[cfg(test)]
mod gateway_tests {
    use super::*;

    fn counters() -> NativeCounterSet {
        decode_gateways([&reads::fixture::row()]).unwrap()[0].counters()
    }

    #[test]
    fn a_gateway_is_one_gate_of_one_pool_with_its_own_counters() {
        let own = counters();
        let facts = CompilerGatewayFacts::from_counters(&own).unwrap();
        assert_eq!((facts.resource_pool_id, facts.maximum_compilers, facts.waiting_compilers), ("2", 1, 2));
        assert!(facts.required && facts.threshold_bytes == Some(9_007_199_254_740_993));

        let accepted = |change: &dyn Fn(&mut NativeCounterSet)| {
            let mut counters = counters();
            change(&mut counters);
            CompilerGatewayFacts::from_counters(&counters).is_ok()
        };
        let labelled = |name: &'static str, value: &'static str| {
            accepted(&|counters| {
                counters.identity.qualifiers.insert(name.into(), value.into());
            })
        };
        assert!(labelled("resource_pool_id", "3"));
        assert!(!labelled("resource_pool_id", "-3") && !labelled("resource_pool_id", "03"));
        assert!(!labelled("native_object", "sys.dm_os_schedulers"));
        assert!(!labelled("another label", "2"));
        assert!(!accepted(&|counters| {
            counters.properties.insert("is_active".into(), "2".into());
        }));
        assert!(!accepted(&|counters| {
            counters.properties.insert("threshold".into(), "1".into());
        }));
        assert!(!accepted(&|counters| {
            counters.counters.pop();
        }));
    }
}
