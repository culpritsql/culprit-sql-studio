//! PostgreSQL reports which holders constrain tuple visibility and how far their XIDs trail the current one.
use crate::telemetry::{
    CollectionDescription, DiagnosticOriginalCondition, DiagnosticOriginalRow, ProviderIncident,
    StateSnapshotDescription, TelemetryRecord,
};
use culprit_model::ObservationBounds;
use culprit_model::resources::CLEANUP_ATTENTION_AGE_SECONDS;
use culprit_model::resources::CleanupHolder;
use culprit_model::{i18n::Message, message};
use culprit_postgres_knowledge::retention::{
    CLEANUP_SLOT_ATTENTION_XIDS, CleanupHorizon, MAX_RETENTION_HOLDERS, RetentionCoverage, RetentionObservation,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
pub struct PostgresCleanupPin {
    pub holder: CleanupHolder,
    pub name: String,
    pub horizon: CleanupHorizon,
    pub native_xid: String,
}

impl PostgresCleanupPin {
    pub(in crate::telemetry) fn native_source(&self) -> &'static str {
        match self.holder {
            CleanupHolder::Session => "pg_stat_activity",
            CleanupHolder::ReplicationSlot => "pg_replication_slots",
            CleanupHolder::PreparedTransaction => "pg_prepared_xacts",
        }
    }

    pub(in crate::telemetry) fn is_valid(&self) -> bool {
        !self.name.is_empty()
            && self.name.len() <= 2048
            && !self.name.chars().any(char::is_control)
            && self.horizon != CleanupHorizon::SharedCatalog
            && self.native_xid.parse::<u32>().is_ok_and(|x| x >= 3 && x.to_string() == self.native_xid)
    }

    fn from_holder(
        source: &CollectionDescription,
        row: &crate::Observation,
        holder: &RetentionObservation,
        eligible: impl Fn(CleanupHorizon) -> bool,
    ) -> Option<Self> {
        let snapshot = source.observation.snapshot()?;
        if !holder.is_valid()
            || !holder.fits_database_capture(&source.target.database()?.database)
            || holder.key().ok()? != row.key
            || holder.source != row.source
            || holder.identity.id != row.source
            || !ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)?.contains(&holder.observed_at)
            || !complete_snapshot(snapshot)
        {
            return None;
        }
        if !eligible_holder(holder) {
            return None;
        }
        let (_, horizon, value) = holder
            .horizons
            .iter()
            .filter_map(|h| {
                let kind = match (holder.holder, h.native_name.as_str()) {
                    (CleanupHolder::Session, "backend_xid" | "backend_xmin")
                    | (CleanupHolder::PreparedTransaction, "transaction")
                    | (CleanupHolder::ReplicationSlot, "xmin") => CleanupHorizon::Data,
                    (CleanupHolder::ReplicationSlot, "catalog_xmin") => CleanupHorizon::Catalog,
                    _ => return None,
                };
                let age = h.transactions_behind.as_deref()?.parse::<u32>().ok()?;
                (eligible(kind)
                    && age > 0
                    && age <= i32::MAX as u32
                    && holder.transactions_behind(kind) == Some(u64::from(age))
                    && (holder.holder != CleanupHolder::ReplicationSlot
                        || u64::from(age) >= CLEANUP_SLOT_ATTENTION_XIDS)
                    && h.protects.contains(&kind))
                .then_some((age, kind, &h.native_value))
            })
            .max_by_key(|(age, kind, _)| (*age, *kind == CleanupHorizon::Data))?;
        let pin = Self { holder: holder.holder, name: holder.name.clone(), horizon, native_xid: value.clone() };
        (row.source == pin.native_source() && pin.is_valid()).then_some(pin)
    }

    pub(in crate::telemetry) fn matches_record(&self, source: &CollectionDescription, row: &TelemetryRecord) -> bool {
        let TelemetryRecord::Operational(row) = row else { return false };
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::Retention(
            holder,
        ))) = &row.body
        else {
            return false;
        };
        Self::from_holder(source, row, holder, |kind| kind == self.horizon).as_ref() == Some(self)
    }

    pub(in crate::telemetry) fn title(&self) -> Message {
        let owner = match self.holder {
            CleanupHolder::Session => message!("incident.pg_cleanup.session", name = &self.name),
            CleanupHolder::PreparedTransaction => message!("incident.pg_cleanup.prepared", name = &self.name),
            CleanupHolder::ReplicationSlot => message!("incident.pg_cleanup.slot", name = &self.name),
        };
        match self.horizon {
            CleanupHorizon::Catalog => {
                message!("incident.pg_cleanup.catalog", owner = owner, xid = &self.native_xid)
            }
            _ => message!("incident.pg_cleanup.data", owner = owner, xid = &self.native_xid),
        }
    }
    pub(in crate::telemetry) fn guidance(&self) -> Message {
        match self.holder {
            CleanupHolder::Session => message!("incident.pg_cleanup.session.next"),
            CleanupHolder::PreparedTransaction => {
                message!("incident.pg_cleanup.prepared.next")
            }
            CleanupHolder::ReplicationSlot => message!("incident.pg_cleanup.slot.next"),
        }
    }
}

fn eligible_holder(holder: &RetentionObservation) -> bool {
    if holder.identity.qualifiers.get("native_id") != Some(&holder.name) {
        return false;
    }
    if holder.holder == CleanupHolder::ReplicationSlot {
        return true;
    }
    let Some(transaction) = &holder.transaction else { return false };
    let start = match holder.holder {
        CleanupHolder::Session => {
            let Some(session) = &holder.session else { return false };
            if session.id != holder.name || holder.identity.qualifiers.get("backend_start") != Some(&session.generation)
            {
                return false;
            }
            transaction
                .started_at
                .as_ref()
                .filter(|at| holder.identity.qualifiers.get("transaction_start") == Some(*at))
        }
        CleanupHolder::PreparedTransaction if transaction.native_id.as_ref() == Some(&holder.name) => {
            transaction.prepared_at.as_ref().filter(|at| holder.identity.qualifiers.get("prepared_at") == Some(*at))
        }
        _ => None,
    };
    start.is_some_and(|at| ObservationBounds::new(at, &holder.observed_at).is_some())
        && holder.age_seconds.is_some_and(|age| age >= CLEANUP_ATTENTION_AGE_SECONDS as f64)
}

fn complete_snapshot(snapshot: &StateSnapshotDescription) -> bool {
    snapshot.sources.iter().all(|input| input.complete_scope && input.error_code.is_none() && input.stopped.is_none())
}

const NATIVE_SOURCES: [&str; 3] = ["pg_stat_activity", "pg_prepared_xacts", "pg_replication_slots"];

/// A native horizon with an unknown distance can precede any measured holder of that horizon.
fn every_distance_known(holders: &[&RetentionObservation], horizon: CleanupHorizon) -> bool {
    holders
        .iter()
        .flat_map(|holder| &holder.horizons)
        .filter(|h| h.protects.contains(&horizon))
        .all(|h| h.transactions_behind.as_deref().and_then(|age| age.parse::<i32>().ok()).is_some_and(|age| age >= 0))
}

#[derive(Default)]
pub(in crate::telemetry) struct PostgresCleanupRoster(BTreeMap<String, BTreeSet<CleanupHorizon>>);
impl PostgresCleanupRoster {
    pub(in crate::telemetry) fn new(
        source: &CollectionDescription,
        rows: &[DiagnosticOriginalRow<'_>],
    ) -> Option<Self> {
        let snapshot = source.observation.snapshot()?;
        let database = &source.target.database()?.database;
        let bounds = ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)?;
        if rows.len() > MAX_RETENTION_HOLDERS + 1 || !complete_snapshot(snapshot) {
            return None;
        }
        let mut counts: BTreeMap<&str, u32> =
            NATIVE_SOURCES.into_iter().chain([RetentionCoverage::SOURCE]).map(|source| (source, 0)).collect();
        let mut coverage = None;
        let mut holders = Vec::new();
        let mut identities = BTreeSet::new();
        for row in rows {
            let TelemetryRecord::Operational(record) = row.record else { return None };
            *counts.get_mut(record.source.as_str())? += 1;
            match &record.body {
                crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                    crate::facts::PostgresFact::RetentionCoverage(c),
                )) if coverage.is_none()
                    && record.source == RetentionCoverage::SOURCE
                    && c.key().ok().as_ref() == Some(&record.key) =>
                {
                    coverage = Some(c);
                }
                crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                    crate::facts::PostgresFact::Retention(h),
                )) if record.source == h.source
                    && h.identity.id == h.source
                    && h.is_valid()
                    && h.fits_database_capture(database)
                    && bounds.contains(&h.observed_at)
                    && identities.insert(&record.key)
                    && h.key().ok().as_ref() == Some(&record.key) =>
                {
                    holders.push(h.as_ref())
                }
                _ => return None,
            }
        }
        let coverage = coverage?;
        if !coverage.is_valid()
            || coverage.native_sources.len() != NATIVE_SOURCES.len()
            || !NATIVE_SOURCES.iter().all(|&s| coverage.native_sources.iter().any(|native| native == s))
            || snapshot.sources.len() != counts.len()
            || !snapshot.sources.iter().all(|input| counts.get(input.source.as_str()) == Some(&input.records))
        {
            return None;
        }
        let mut selected = Self::default();
        for horizon in [CleanupHorizon::Data, CleanupHorizon::Catalog] {
            if coverage.qualified_horizons.contains(&horizon) && every_distance_known(&holders, horizon) {
                for holder in crate::telemetry::oldest_retention_holders(holders.iter().copied(), horizon) {
                    selected.0.entry(holder.key().ok()?).or_default().insert(horizon);
                }
            }
        }
        Some(selected)
    }

    pub(in crate::telemetry) fn condition(
        &self,
        source: &CollectionDescription,
        row: &TelemetryRecord,
    ) -> Option<DiagnosticOriginalCondition> {
        let TelemetryRecord::Operational(row) = row else { return None };
        let horizons = self.0.get(&row.key)?;
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::Retention(
            holder,
        ))) = &row.body
        else {
            return None;
        };
        let pin = PostgresCleanupPin::from_holder(source, row, holder, |kind| horizons.contains(&kind))?;
        Some(DiagnosticOriginalCondition::Provider {
            incident: ProviderIncident::PostgresCleanupHorizon { pin: Box::new(pin) },
        })
    }
}
