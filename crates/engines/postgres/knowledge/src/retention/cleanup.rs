//! Decide which native cleanup horizons a complete capture can attribute.
//! A replayed row can confirm an existing pin. Only a roster with the oldest holders can nominate it.
use super::{
    CleanupHorizon, MAX_RETENTION_HOLDERS, RetentionCoverage, RetentionObservation, RetentionSnapshot,
    RetentionSourceCoverage, every_distance_known, oldest_retention_holders, read,
};
use crate::{
    diagnostic_incident::PostgresDiagnosticIncident,
    facts::{PostgresFact, rows::OwnRow},
    incident_history::PostgresIncidentFamily,
};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, IncidentCase, OtherTrouble},
    incident_limit::{Extent, IncidentLimit},
    named_parts::Names,
};
use culprit_model::{
    ObservationBounds, Result, StateSourceCoverage,
    coverage::read_outcome,
    derived_diagnosis::DerivedParticipantRole as Role,
    i18n::Message,
    locate_error, message,
    resources::{CLEANUP_ATTENTION_AGE_SECONDS, CLEANUP_SLOT_ATTENTION_XIDS, CleanupHolder},
};
use culprit_protocol::{
    CollectionStop, CollectionTarget, DatasetFields, NativeRecordIdentity, SourcePartition, StateSnapshotDescription,
    derived_diagnosis::responsibility::SeenSession,
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::{Asks, First, Opener},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct PostgresCleanupPin {
    pub holder: CleanupHolder,
    pub name: String,
    pub horizon: CleanupHorizon,
    pub native_xid: String,
    /// Whose transaction it is. `None` for a slot without a connected consumer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub session: Option<Box<SeenSession>>,
}

const TOO_LONG: IncidentLimit = IncidentLimit::Decided("how long and how far it holds cleanup back");

impl DeclaredCase for PostgresCleanupPin {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Database,
        opened_by: &[Opener::Read(
            "postgres.cleanup",
            First::Sorted(
                "native_source<>'cleanup-horizon-coverage',least(row_number() OVER (ORDER BY of_data DESC NULLS LAST),",
            ),
        )],
        asks: Asks::OwnReport,
        limit: TOO_LONG,
        responsible: crate::who::OLD_ROWS,
        names: &[Names::Session { role: Role::Retainer, session: |pin| pin.session.as_deref().cloned() }],
        // A session and its transaction end with the server.
        over: IncidentRecovery::Listed(AfterRestart::Over),
        shown_by: |pin| pin.is_held_by(CleanupHolder::Session),
        words: CaseWords {
            title: Self::title,
            next_step: Self::guidance,
            verify: |_| message!("incident.pg_cleanup.verify"),
        },
    };
    // A slot and a prepared transaction are saved.
    const OTHERS: &'static [OtherTrouble<Self>] = &[
        OtherTrouble {
            limit: TOO_LONG,
            responsible: crate::who::PREPARED_TRANSACTION,
            over: IncidentRecovery::Listed(AfterRestart::GoesOn),
            shown_by: |pin| pin.is_held_by(CleanupHolder::PreparedTransaction),
        },
        OtherTrouble {
            limit: TOO_LONG,
            responsible: crate::who::SLOT_KEEPS_ROWS,
            over: IncidentRecovery::Listed(AfterRestart::GoesOn),
            shown_by: |pin| pin.is_held_by(CleanupHolder::ReplicationSlot),
        },
    ];
}

impl IncidentCase for PostgresCleanupPin {
    type Incident = PostgresDiagnosticIncident;

    fn family(&self) -> PostgresIncidentFamily {
        PostgresIncidentFamily::Cleanup
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        identity.is_operational_from(self.native_source())
    }

    /// It doesn't say enough to name its row.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
    }

    /// The oldest transaction that a holder still needs changes while the trouble goes on.
    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(vec![self.native_source(), &self.name])
    }
}

impl PostgresCleanupPin {
    pub fn native_source(&self) -> &'static str {
        read::native_source(self.holder)
    }

    pub fn is_valid(&self) -> bool {
        !self.name.is_empty()
            && self.name.len() <= 2048
            && !self.name.chars().any(char::is_control)
            && self.horizon != CleanupHorizon::SharedCatalog
            && self.native_xid.parse::<u32>().is_ok_and(|x| x >= 3 && x.to_string() == self.native_xid)
    }

    fn is_held_by(&self, holder: CleanupHolder) -> Option<Extent> {
        (self.is_valid() && self.holder == holder).then(Extent::default)
    }

    fn title(&self) -> Message {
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
    fn guidance(&self) -> Message {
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

/// Cleanup holders are read against a single PostgreSQL database. The native
/// holder can still protect a server-wide horizon from that database.
pub fn holder_database<'a, D>(
    target: &'a CollectionTarget,
    partition: &SourcePartition,
    dataset: &DatasetFields<D>,
) -> Option<&'a str> {
    if !matches!(dataset, DatasetFields::Cleanup) || *partition != SourcePartition::Target {
        return None;
    }
    target.database().filter(|database| database.engine == crate::ID).map(|database| database.database.as_str())
}

/// The host binds the native body to the captured source and row key.
pub enum CleanupRow<'a> {
    Coverage { source: &'a str, key: &'a str, coverage: &'a RetentionCoverage },
    Holder { source: &'a str, key: &'a str, holder: &'a RetentionObservation },
}

pub struct CleanupCapture<'a> {
    database: &'a str,
    bounds: ObservationBounds,
    sources: &'a [StateSourceCoverage],
}

impl<'a> CleanupCapture<'a> {
    /// A list that ended at its limit of rows still has the oldest holders, because they come first.
    pub fn from_snapshot<D>(database: &'a str, snapshot: &'a StateSnapshotDescription<D>) -> Option<Self> {
        let has_the_oldest = |source: &StateSourceCoverage| {
            (source.complete_scope || source.unknown_rest) && source.error_code.is_none() && source.stopped.is_none()
        };
        if !snapshot.sources.iter().all(has_the_oldest) {
            return None;
        }
        let bounds = ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)?;
        Some(Self { database, bounds, sources: &snapshot.sources })
    }

    fn accepts(&self, source: &str, key: &str, holder: &RetentionObservation) -> bool {
        holder.source == source
            && holder.identity.id == source
            && holder.is_valid()
            && holder.captured_in(self.database, &self.bounds)
            && holder.key().is_ok_and(|observed| observed == key)
    }

    /// The oldest transaction that a holder needs can be another one by now.
    pub fn matches_pin(&self, row: CleanupRow<'_>, pin: &PostgresCleanupPin) -> bool {
        self.pin(row, |_| true).is_some_and(|now| (now.holder, &now.name) == (pin.holder, &pin.name))
    }

    /// The holder is still there, and what it needs is recent.
    pub fn no_longer_holds(&self, row: CleanupRow<'_>) -> bool {
        let CleanupRow::Holder { source, key, holder } = row else { return false };
        self.accepts(source, key, holder)
            && [CleanupHorizon::Data, CleanupHorizon::Catalog]
                .into_iter()
                .all(|horizon| every_distance_known([holder], horizon))
            && self.pin(row, |_| true).is_none()
    }

    fn pin(&self, row: CleanupRow<'_>, eligible: impl Fn(CleanupHorizon) -> bool) -> Option<PostgresCleanupPin> {
        let CleanupRow::Holder { source, key, holder } = row else { return None };
        if !self.accepts(source, key, holder) || !eligible_holder(holder) {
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
                let age = holder.qualified_distance(h)?;
                (eligible(kind)
                    && age > 0
                    && holder.transactions_behind(kind) == Some(age)
                    && (holder.holder != CleanupHolder::ReplicationSlot || age >= CLEANUP_SLOT_ATTENTION_XIDS)
                    && h.protects.contains(&kind))
                .then_some((age, kind, &h.native_value))
            })
            .max_by_key(|(age, kind, _)| (*age, *kind == CleanupHorizon::Data))?;
        let pin = PostgresCleanupPin {
            holder: holder.holder,
            name: holder.name.clone(),
            horizon,
            native_xid: value.clone(),
            session: holder.seen_session().map(Box::new),
        };
        (holder.source == pin.native_source() && pin.is_valid()).then_some(pin)
    }

    /// Unknown bodies invalidate the roster. Skipping such a row could nominate a younger holder.
    pub fn qualify<'row>(
        self,
        rows: impl ExactSizeIterator<Item = Option<CleanupRow<'row>>>,
    ) -> Option<CleanupRoster<'a>> {
        if rows.len() > MAX_RETENTION_HOLDERS + 1 {
            return None;
        }
        let native_sources = read::Kind::ALL.map(read::Kind::source);
        let mut counts: BTreeMap<_, u32> =
            native_sources.into_iter().chain([RetentionCoverage::SOURCE]).map(|source| (source, 0)).collect();
        let mut coverage = None;
        let mut holders = Vec::new();
        let mut identities = BTreeSet::new();
        for row in rows {
            let source = match row? {
                CleanupRow::Coverage { source, key, coverage: observed }
                    if coverage.is_none() && source == RetentionCoverage::SOURCE && observed.key().ok()? == key =>
                {
                    coverage = Some(observed);
                    source
                }
                CleanupRow::Holder { source, key, holder }
                    if self.accepts(source, key, holder) && identities.insert(key) =>
                {
                    holders.push(holder);
                    source
                }
                _ => return None,
            };
            *counts.get_mut(source)? += 1;
        }
        let coverage = coverage?;
        if !coverage.is_valid()
            || coverage.native_sources.len() != native_sources.len()
            || !native_sources.iter().all(|&s| coverage.native_sources.iter().any(|native| native == s))
            || self.sources.len() != counts.len()
            || !self.sources.iter().all(|input| counts.get(input.source.as_str()) == Some(&input.records))
        {
            return None;
        }
        let mut selected = CleanupRoster { capture: self, horizons: BTreeMap::new() };
        for horizon in [CleanupHorizon::Data, CleanupHorizon::Catalog] {
            if coverage.qualified_horizons.contains(&horizon) && every_distance_known(holders.iter().copied(), horizon)
            {
                for holder in oldest_retention_holders(holders.iter().copied(), horizon) {
                    selected.horizons.entry(holder.key().ok()?).or_default().insert(horizon);
                }
            }
        }
        Some(selected)
    }
}

/// What the host's row says about cleanup. `None` is a row of another read.
pub fn cleanup_row<Row: OwnRow>(row: &Row) -> Option<CleanupRow<'_>> {
    let sample = row.sample();
    let (source, key) = (sample.source.as_str(), sample.key);
    match row.lend()? {
        PostgresFact::RetentionCoverage(coverage) => Some(CleanupRow::Coverage { source, key, coverage }),
        PostgresFact::Retention(holder) => Some(CleanupRow::Holder { source, key, holder }),
        _ => None,
    }
}

impl RetentionSnapshot {
    /// The holders of a saved capture, with what each of its reads could see. `None` without the row that says which
    /// horizons the reads cover: the holders alone don't say which one is the oldest.
    pub fn from_rows<'a>(
        sources: &[StateSourceCoverage],
        rows: impl IntoIterator<Item = Option<CleanupRow<'a>>>,
        complete: bool,
    ) -> Result<Option<Self>> {
        let invalid = || locate_error!(CollectionStop::InvalidPage.error());
        let mut coverage = None;
        let mut holders = Vec::new();
        for row in rows {
            match row.ok_or_else(invalid)? {
                CleanupRow::Coverage { coverage: observed, .. } if coverage.is_none() => coverage = Some(observed),
                CleanupRow::Holder { holder, .. } => holders.push(holder.clone()),
                CleanupRow::Coverage { .. } => return Err(invalid()),
            }
        }
        let Some(coverage) = coverage.cloned() else { return Ok(None) };
        let sources = coverage
            .native_sources
            .iter()
            .map(|name| {
                let read = sources.iter().find(|read| read.source == *name).ok_or_else(invalid)?;
                let rows = holders.iter().filter(|holder| holder.source == *name).count();
                Ok(RetentionSourceCoverage { source: name.clone(), state: read_outcome(read, rows, complete)?.state })
            })
            .collect::<Result<_>>()?;
        let snapshot = Self { holders, sources, coverage };
        snapshot.is_valid().then_some(snapshot).ok_or_else(invalid).map(Some)
    }
}

pub struct CleanupRoster<'a> {
    capture: CleanupCapture<'a>,
    horizons: BTreeMap<String, BTreeSet<CleanupHorizon>>,
}

impl CleanupRoster<'_> {
    pub fn pin(&self, row: CleanupRow<'_>) -> Option<PostgresCleanupPin> {
        let CleanupRow::Holder { key, .. } = row else { return None };
        let horizons = self.horizons.get(key)?;
        self.capture.pin(row, |kind| horizons.contains(&kind))
    }
}

#[cfg(test)]
mod tests;
