//! Observed cleanup retainers keep native horizons and lifecycle context separate from causal claims.
use culprit_check_kit::maintenance::RetentionSlotProof;
use culprit_model::{
    ActivityKey, MeasurementScope, NativeActivityIdentity, NativeIdentity, NativeQueryIdentity, Result, SourceState,
    derived_diagnosis::DerivedSessionState,
    ids::valid_evidence_key as valid_key,
    locate_error,
    plan::{ActivityClient, PayloadUnavailable, digest},
    resources::{CleanupHolder, OpenTransaction, TransactionActivity},
    time::canonical_time,
};
use culprit_model::{ClientName, Counter};
use culprit_protocol::{
    ActivityWaitOwner, CollectionStop, TransactionWaitOwner,
    declared_reads::{ReadRow, Shared, Texts},
    derived_diagnosis::{
        participants::DerivedActor,
        responsibility::{SeenSession, SeenStatement, WhenItRan},
    },
};
use family_knowledge::activity::{began_with, statement_identity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

pub const MAX_RETENTION_HOLDERS: usize = 4096;
pub const MAX_TRANSACTION_METADATA_RETAINERS: usize = 32;

pub use culprit_model::resources::{CLEANUP_SLOT_ATTENTION_XIDS, CleanupHorizon};

/// A native horizon and its transaction distance, not a count of rows or bytes it prevents reclaiming.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct RetentionHorizon {
    pub protects: Vec<CleanupHorizon>,
    pub native_name: String,
    pub native_value: String,
    pub transactions_behind: Option<Counter>,
}
impl RetentionHorizon {
    fn is_valid(&self) -> bool {
        let mut protections = BTreeSet::new();
        !self.protects.is_empty()
            && self.protects.len() <= 3
            && self.protects.iter().all(|horizon| protections.insert(*horizon))
            && valid_key(&self.native_name)
            && valid_key(&self.native_value)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum RetentionQueryRelationship {
    ExecutingAtObservation,
    PreviousStatement,
}

/// A statement observed in the retaining session. Neither relationship proves which code opened the transaction.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct RetentionQueryContext {
    pub identity: Option<NativeQueryIdentity>,
    pub started_at: Option<String>,
    pub relationship: RetentionQueryRelationship,
}
impl RetentionQueryContext {
    fn is_valid(&self) -> bool {
        (self.identity.is_some() || self.started_at.is_some())
            && self.identity.as_ref().is_none_or(NativeQueryIdentity::is_valid)
            && self.started_at.as_deref().is_none_or(valid_time)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct RetentionTransactionContext {
    pub native_id: Option<String>,
    pub started_at: Option<String>,
    /// Preparation time is not an invented transaction begin time.
    pub prepared_at: Option<String>,
}
impl RetentionTransactionContext {
    fn is_valid(&self) -> bool {
        (self.native_id.is_some() || self.started_at.is_some() || self.prepared_at.is_some())
            && self.native_id.as_deref().is_none_or(valid_key)
            && [&self.started_at, &self.prepared_at].into_iter().flatten().all(|at| valid_time(at))
    }
}

/// One current native retainer. Slot names without a creation generation never establish historical continuity.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct RetentionObservation {
    pub source: String,
    pub identity: NativeIdentity,
    pub observed_at: String,
    pub scope: MeasurementScope,
    pub holder: CleanupHolder,
    pub name: String,
    pub horizons: Vec<RetentionHorizon>,
    pub session: Option<NativeActivityIdentity>,
    /// A native PID without a visible generation cannot be joined to a sampled application session.
    pub unresolved_session_id: Option<String>,
    pub transaction: Option<RetentionTransactionContext>,
    pub query: Option<RetentionQueryContext>,
    pub client: Option<ActivityClient>,
    pub activity: TransactionActivity,
    pub native_state: Option<String>,
    pub age_seconds: Option<f64>,
    pub database: Option<String>,
    /// Application code ownership is not established by a login, application name or previous SQL statement.
    pub code_ownership: PayloadUnavailable,
}
fn valid_time(at: &str) -> bool {
    at.len() <= 64 && canonical_time(at).is_ok()
}
impl ReadRow for RetentionObservation {
    /// A holder's client name lost its passwords when it was read.
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |holder| holder.scope;
    fn key(&self) -> Result<String> {
        Self::key(self)
    }
    fn is_valid(&self) -> bool {
        Self::is_valid(self)
    }
}

impl RetentionObservation {
    /// Admit a native holder into a database capture without promoting another scope to database ownership.
    /// Database-scoped holders require an explicit exact label. Server-scoped horizons may affect the selected
    /// database globally; their optional database label remains context rather than an exclusive owner.
    pub fn fits_database_capture(&self, database: &str) -> bool {
        match self.scope {
            MeasurementScope::Database => {
                self.database.as_deref().is_some_and(|name| !name.is_empty() && name == database)
            }
            MeasurementScope::Server => true,
            _ => false,
        }
    }

    pub(crate) fn captured_in(&self, database: &str, bounds: &culprit_model::ObservationBounds) -> bool {
        self.fits_database_capture(database)
            && bounds.contains(&self.observed_at)
            && (read::Kind::declared(&self.source).is_none() || self.source == read::native_source(self.holder))
    }

    /// Whoever has the transaction that this holder keeps open, or reads from the slot. `None` if the row names nobody.
    pub fn seen_session(&self) -> Option<SeenSession> {
        let actor = match (self.holder, &self.session) {
            (CleanupHolder::PreparedTransaction, _) => DerivedActor::WaitOwner(ActivityWaitOwner::Transaction {
                native_id: self.name.clone(),
                owner: TransactionWaitOwner::Prepared,
            }),
            (_, Some(session)) => DerivedActor::Activity(self.activity_key(session)),
            (_, None) => return None,
        };
        let running = self.running_query();
        Some(SeenSession {
            actor,
            client: self.client.clone(),
            state: match self.activity {
                TransactionActivity::IdleInTransaction => Some(DerivedSessionState::IdleInTransaction),
                _ => running.map(|_| DerivedSessionState::Running),
            },
            native_state: self.native_state.clone(),
            database: self.database.clone(),
            transaction_age_ms: self.age_seconds.map(|age| Counter::new((age.max(0.0) * 1_000.0) as u64)),
            statement: self.session.as_ref().and_then(|session| self.seen_statement(session)),
        })
    }

    /// When the query began that was still running.
    fn running_query(&self) -> Option<&str> {
        let query = self.query.as_ref()?;
        (query.relationship == RetentionQueryRelationship::ExecutingAtObservation)
            .then_some(query.started_at.as_deref()?)
    }

    fn transaction_start(&self) -> Option<&str> {
        self.transaction.as_ref()?.started_at.as_deref()
    }

    /// The same key that the polls give the session.
    fn activity_key(&self, session: &NativeActivityIdentity) -> ActivityKey {
        let running = self.running_query();
        ActivityKey {
            session: session.clone(),
            request: running
                .map(|began| NativeActivityIdentity { id: "statement".into(), generation: began.to_owned() }),
            transaction: self.transaction_start().filter(|_| running.is_none()).map(str::to_owned),
        }
    }

    fn seen_statement(&self, session: &NativeActivityIdentity) -> Option<SeenStatement> {
        let began = self.query.as_ref()?.started_at.as_deref()?;
        let ran = match (self.running_query(), self.transaction_start()) {
            (None, _) => WhenItRan::Before,
            (Some(query), Some(transaction)) if began_with(transaction, query) => WhenItRan::WholeTransaction,
            (Some(_), _) => WhenItRan::Then,
        };
        Some(SeenStatement { identity: statement_identity(&session.id, &session.generation, began), ran, row: None })
    }

    pub fn key(&self) -> Result<String> {
        self.identity.key()
    }
    pub fn is_valid(&self) -> bool {
        let text = |value: &String| value.len() <= 2048 && !value.chars().any(char::is_control);
        let mut names = BTreeSet::new();
        valid_key(&self.source)
            && self.identity.is_valid()
            && self.scope != MeasurementScope::Unknown
            && valid_time(&self.observed_at)
            && text(&self.name)
            && !self.name.is_empty()
            && !self.horizons.is_empty()
            && self.horizons.len() <= 8
            && self.horizons.iter().all(|h| h.is_valid() && names.insert(&h.native_name))
            && self.session.as_ref().is_none_or(NativeActivityIdentity::is_valid)
            && self.unresolved_session_id.as_deref().is_none_or(valid_key)
            && (self.session.is_none() || self.unresolved_session_id.is_none())
            && self.transaction.as_ref().is_none_or(RetentionTransactionContext::is_valid)
            && self.query.as_ref().is_none_or(RetentionQueryContext::is_valid)
            && (self.query.is_none() || self.session.is_some())
            && self.client.as_ref().is_none_or(ActivityClient::is_valid)
            && [&self.native_state, &self.database].into_iter().flatten().all(text)
            && self.age_seconds.is_none_or(|age| age.is_finite() && age >= 0.0)
    }
    /// The built-in reader measures age(xid) as a signed 32-bit distance.
    /// Embedded sources can report the full range of their exact counters.
    fn qualified_distance(&self, horizon: &RetentionHorizon) -> Option<u64> {
        let age = horizon.transactions_behind.map(Counter::get)?;
        (read::Kind::declared(&self.source).is_none() || i32::try_from(age).is_ok()).then_some(age)
    }

    pub fn transactions_behind(&self, kind: CleanupHorizon) -> Option<u64> {
        self.horizons
            .iter()
            .filter(|horizon| horizon.protects.contains(&kind))
            .filter_map(|horizon| horizon.transactions_behind.map(Counter::get))
            .max()
    }
    /// What holds the rows back, as its client names itself, or its login when it doesn't.
    fn program(&self) -> Option<ClientName> {
        let client = self.client.as_ref()?;
        client.application.as_ref().or(client.user.as_ref()).map(ClientName::shown)
    }

    /// Existing presentation vocabulary, projected from a selected native horizon; never used as a fallback read.
    pub fn display(&self, kind: CleanupHorizon) -> OpenTransaction {
        OpenTransaction {
            catalog_only: kind != CleanupHorizon::Data,
            session: self.name.clone(),
            seconds: self.age_seconds.unwrap_or(0.0),
            program: self.program(),
            activity: self.activity,
            state: self.native_state.clone(),
            holder: self.holder,
            xid_age: self.transactions_behind(kind).map(|age| age as f64),
            database: self.database.clone(),
            ..Default::default()
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct RetentionSourceCoverage {
    pub source: String,
    pub state: SourceState,
}

/// Native profile qualification, carried even when no holder rows exist. Read completeness still comes from the
/// authenticated capture's source outcomes; this metadata alone can never establish a complete boundary.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct RetentionCoverage {
    pub native_sources: Vec<String>,
    pub qualified_horizons: Vec<CleanupHorizon>,
}
impl ReadRow for RetentionCoverage {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        Self::key(self)
    }
    fn is_valid(&self) -> bool {
        Self::is_valid(self)
    }
}

impl RetentionCoverage {
    pub const SOURCE: &str = "cleanup-horizon-coverage";
    pub fn key(&self) -> Result<String> {
        serde_json::to_vec(self)
            .map(|bytes| digest(&bytes))
            .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))
    }
    pub fn is_valid(&self) -> bool {
        let mut sources = BTreeSet::new();
        let mut horizons = BTreeSet::new();
        !self.native_sources.is_empty()
            && self.native_sources.len() <= 16
            && self
                .native_sources
                .iter()
                .all(|source| valid_key(source) && source != Self::SOURCE && sources.insert(source))
            && self.qualified_horizons.len() <= 3
            && self.qualified_horizons.iter().all(|horizon| horizons.insert(*horizon))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_postgres_portable::ID)]
pub struct RetentionSnapshot {
    pub holders: Vec<RetentionObservation>,
    pub sources: Vec<RetentionSourceCoverage>,
    pub coverage: RetentionCoverage,
}
impl RetentionCoverage {
    /// Captured populations and replayed holder references use the same membership and source rules.
    pub(crate) fn valid_population<'a>(
        &self,
        sources: &[RetentionSourceCoverage],
        holders: impl ExactSizeIterator<Item = &'a RetentionObservation>,
    ) -> bool {
        if !self.is_valid() || sources.len() != self.native_sources.len() || holders.len() > MAX_RETENTION_HOLDERS {
            return false;
        }
        let mut names = BTreeSet::new();
        if !sources
            .iter()
            .all(|source| self.native_sources.contains(&source.source) && names.insert(source.source.as_str()))
        {
            return false;
        }
        let mut identities = BTreeSet::new();
        let mut observed = BTreeSet::new();
        for holder in holders {
            if !holder.is_valid()
                || !names.contains(holder.source.as_str())
                || !holder.key().is_ok_and(|key| identities.insert(key))
            {
                return false;
            }
            observed.insert(holder.source.as_str());
        }
        sources.iter().all(|source| {
            let present = observed.contains(source.source.as_str());
            match source.state {
                SourceState::Collected => present,
                SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable => !present,
                SourceState::Partial => true,
            }
        })
    }

    pub(crate) fn complete_observations<'a>(
        &self,
        sources: &[RetentionSourceCoverage],
        holders: impl Iterator<Item = &'a RetentionObservation>,
        horizon: CleanupHorizon,
    ) -> bool {
        self.qualified_horizons.contains(&horizon)
            && sources.iter().all(|source| matches!(source.state, SourceState::Collected | SourceState::Empty))
            && every_distance_known(holders, horizon)
    }
}

impl RetentionSnapshot {
    pub fn is_valid(&self) -> bool {
        self.coverage.valid_population(&self.sources, self.holders.iter())
    }

    /// Source visibility and native boundary qualification are both necessary. A complete database read does not
    /// establish the shared-catalog boundary across databases.
    pub fn is_horizon_complete(&self, horizon: CleanupHorizon) -> bool {
        self.is_valid() && self.complete_observations(horizon)
    }

    fn complete_observations(&self, horizon: CleanupHorizon) -> bool {
        self.coverage.complete_observations(&self.sources, self.holders.iter(), horizon)
    }

    /// The table checks use data holders, even when a catalog horizon is older.
    pub fn data_cleanup_holders(&self) -> Vec<OpenTransaction> {
        let horizon = CleanupHorizon::Data;
        self.oldest_observed(horizon)
            .into_iter()
            .filter(|row| row.transactions_behind(horizon).is_some_and(|age| age > 0))
            .map(|row| row.display(horizon))
            .collect()
    }

    /// A complete horizon identifies a slot only when the slot itself is the
    /// unique oldest observed holder. A different holder's lead proves nothing
    /// about a younger slot, even if the slot has a positive distance.
    pub fn unique_slot_proofs(&self) -> Vec<RetentionSlotProof> {
        if !self.is_valid() {
            return Vec::new();
        }
        self.coverage
            .qualified_horizons
            .iter()
            .copied()
            .filter(|&horizon| self.complete_observations(horizon))
            .filter_map(|horizon| {
                let oldest = oldest_retention_holders(&self.holders, horizon);
                let [slot] = oldest.as_slice() else { return None };
                if slot.holder != CleanupHolder::ReplicationSlot || slot.source != read::Kind::Slot.source() {
                    return None;
                }
                Some(RetentionSlotProof {
                    key: slot.key().ok()?,
                    horizon,
                    name: slot.name.clone(),
                    transactions: slot.transactions_behind(horizon).filter(|age| *age > 0)?,
                })
            })
            .collect()
    }

    /// Select each horizon independently and preserve ties. Partial reads never establish a unique global oldest.
    pub fn oldest_observed(&self, kind: CleanupHorizon) -> Vec<&RetentionObservation> {
        if !self.is_valid() {
            return Vec::new();
        }
        oldest_retention_holders(&self.holders, kind)
    }
}

/// A native horizon with an unknown distance can precede any measured holder of that horizon.
fn every_distance_known<'a>(
    holders: impl IntoIterator<Item = &'a RetentionObservation>,
    horizon: CleanupHorizon,
) -> bool {
    holders.into_iter().all(|holder| {
        holder.horizons.iter().filter(|h| h.protects.contains(&horizon)).all(|h| holder.qualified_distance(h).is_some())
    })
}

/// Age is the engine's XID distance. Equal ages retain each observed holder of the same boundary.
pub(crate) fn oldest_retention_holders<'a>(
    holders: impl IntoIterator<Item = &'a RetentionObservation>,
    kind: CleanupHorizon,
) -> Vec<&'a RetentionObservation> {
    let mut oldest = None;
    let mut result = Vec::new();
    for holder in holders {
        let Some(age) = holder.transactions_behind(kind) else { continue };
        if oldest.is_some_and(|max| age < max) {
            continue;
        }
        if oldest != Some(age) {
            result.clear();
            oldest = Some(age);
        }
        result.push(holder);
    }
    result
}

pub mod cleanup;
mod projection;
pub mod read;

pub(crate) fn declares_cleanup_row(name: &str) -> bool {
    name == RetentionCoverage::SOURCE || read::Kind::declared(name).is_some()
}

/// The holders eligible to be diagnosed, tied to the native horizon and original row key.
pub fn diagnosis_holders(read: &RetentionSnapshot) -> Vec<culprit_check_kit::maintenance::RetainedCleanup> {
    use culprit_check_kit::maintenance::RetainedCleanup;
    if !read.is_valid() {
        return Vec::new();
    }
    let mut result = Vec::new();
    for horizon in [CleanupHorizon::Data, CleanupHorizon::Catalog] {
        let complete = read.complete_observations(horizon);
        let oldest = oldest_retention_holders(&read.holders, horizon);
        let tied = oldest.len() as u32;
        for row in oldest {
            if row.holder != CleanupHolder::ReplicationSlot && row.age_seconds.is_none() {
                continue;
            }
            if horizon == CleanupHorizon::Catalog
                && row.transactions_behind(CleanupHorizon::Data) == row.transactions_behind(CleanupHorizon::Catalog)
            {
                continue;
            }
            let Ok(key) = row.key() else { continue };
            result.push(RetainedCleanup {
                holder: row.display(horizon),
                key,
                horizon,
                complete,
                tied,
                program: row.program(),
            });
        }
    }
    result
}
