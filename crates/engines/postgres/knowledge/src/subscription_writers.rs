//! Who else writes to the tables of a subscription. Its worker stops at the first row that it can't apply because the same
//! key is there already. Somebody on this server wrote that row, in a transaction that has ended, because the worker waits
//! for one that is still open. The server doesn't keep whose it was. It only shows who writes to these tables now, and which
//! other subscriptions fill them.
use crate::replication_errors::{
    PostgresErrorInterval, PostgresReplicationError, PostgresSubscriptionConflict as Conflict,
};
use culprit_model::{
    ClientName, GrammarProfile, MeasurementScope, NativeActivityIdentity, ObservationBounds, Result,
    StateSourceCoverage,
    coverage::SourcePart,
    ids::valid_evidence_key,
    locate_error,
    plan::{ActivityClient, DefinitionPayload},
    time::canonical_time,
};
use culprit_protocol::{
    CollectionStop, DefinitionContentKind, DefinitionFields, NativeReadContext, NativeRow,
    declared_reads::{NestedTexts, ReadRow, Shared, Texts},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod answer;
mod sql;
#[cfg(test)]
pub(crate) mod tests;

pub use answer::SubscriptionWritersAnswer;
pub use sql::{ROWS, query};

pub const SUBSCRIPTION_WRITERS_SOURCE: &str = "subscription-writers";
/// So many sessions and other subscriptions an answer names at most.
pub const MAX_SUBSCRIPTION_WRITERS: usize = 16;
/// So many tables an answer names of each of them. It counts the others.
const NAMED_TABLES: usize = 3;

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

impl Conflict {
    /// The worker can't go on: the key of the row that it has to write is there already. After the other conflicts it does.
    pub const fn stops_the_worker(self) -> bool {
        matches!(self, Self::InsertExists | Self::UpdateExists | Self::MultipleUnique)
    }
}

impl PostgresErrorInterval {
    /// The conflicts at which the worker stopped while the errors were counted.
    fn conflicts_in_the_way(&self) -> impl Iterator<Item = Conflict> + '_ {
        let counted = (self.error == PostgresReplicationError::Apply).then(|| self.subscription_conflict_changes());
        counted.into_iter().flatten().map(|(kind, _)| kind).filter(|kind| kind.stops_the_worker())
    }

    /// Somebody else had written the row that the worker wanted to write.
    pub fn stopped_at_a_row(&self) -> bool {
        self.conflicts_in_the_way().next().is_some()
    }
}

/// The subscription that an incident is about, and what was in its way.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct StoppedSubscription {
    pub id: String,
    pub name: String,
    pub conflicts: Vec<Conflict>,
    /// The last read that found more of them. Whoever began to write there later isn't named.
    pub counted_at: String,
}

impl StoppedSubscription {
    /// `None` if the server didn't count such a row together with the errors. Then something else is wrong, or the release
    /// is older than 18 and doesn't count them.
    pub fn of(interval: &PostgresErrorInterval, id: &str) -> Option<Self> {
        let conflicts = interval.conflicts_in_the_way().collect();
        let counted_at = interval.after.observed_at.clone();
        let stopped = Self { id: id.to_owned(), name: interval.subject.clone(), conflicts, counted_at };
        stopped.is_valid().then_some(stopped)
    }

    pub fn is_valid(&self) -> bool {
        self.id.parse::<u32>().is_ok_and(|id| id > 0 && id.to_string() == self.id)
            && valid_evidence_key(&self.name)
            && !self.conflicts.is_empty()
            && self.conflicts.iter().all(|kind| kind.stops_the_worker())
            && self.conflicts.is_sorted_by(|one, next| one < next)
            && ObservationBounds::new(&self.counted_at, &self.counted_at).is_some()
    }
}

/// The tables of the subscription that somebody else writes to, too.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct SharedTables {
    pub names: Vec<String>,
    #[ts(type = "number")]
    pub count: u32,
}

impl SharedTables {
    fn decode(row: &impl NativeRow) -> Result<Self> {
        let names: Vec<String> = serde_json::from_str(required(row, "names")?).map_err(|_| locate_error!(invalid()))?;
        Ok(Self { names, count: number(row, "tables")? })
    }

    /// A table that somebody has dropped meanwhile has no name any more.
    fn is_valid(&self) -> bool {
        self.count > 0
            && self.names.len() <= NAMED_TABLES.min(self.count as usize)
            && self.names.iter().all(|name| valid_evidence_key(name))
    }
}

/// A session that writes to such a table, in a transaction that was open already when the conflicts were counted.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct WritingSession {
    pub session: NativeActivityIdentity,
    pub client: ActivityClient,
    pub transaction_began_at: String,
    /// Its last statement. A transaction that waits for its client doesn't run one.
    pub statement: Option<DefinitionPayload>,
    /// It's the worker of this other subscription.
    pub subscription: Option<String>,
    pub tables: SharedTables,
}

/// Another subscription that fills such a table, whether it does so now or not.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct OtherSubscription {
    pub name: String,
    pub is_enabled: bool,
    pub tables: SharedTables,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct SubscriptionWriters {
    pub subscription: StoppedSubscription,
    pub observed_at: String,
    pub sessions: Vec<WritingSession>,
    pub subscriptions: Vec<OtherSubscription>,
}

pub struct SubscriptionWritersRead {
    pub context: NativeReadContext,
    pub writers: SubscriptionWriters,
    pub coverage: StateSourceCoverage,
}

impl WritingSession {
    fn decode(row: &impl NativeRow, grammar: &GrammarProfile) -> Result<Self> {
        let client = |name| optional(row, name).filter(|name| !name.is_empty()).map(ClientName::from);
        Ok(Self {
            session: NativeActivityIdentity {
                id: required(row, "pid")?.to_owned(),
                generation: canonical_time(required(row, "started")?)?,
            },
            client: ActivityClient { application: client("application"), user: client("login"), host: client("host") },
            transaction_began_at: canonical_time(required(row, "began")?)?,
            statement: sql::STATEMENT.read(row, sql::MAX_STATEMENT_BYTES)?.map(|text| text.payload(grammar)),
            subscription: optional(row, "subscription").map(str::to_owned),
            tables: SharedTables::decode(row)?,
        })
    }
}

impl ReadRow for SubscriptionWriters {
    const TEXTS: Texts<Self> = Texts::Nested(NestedTexts {
        at: &["sessions/*/statement"],
        asked: &[],
        record: |writers, fields| writers.record_definitions(fields),
        mask: |writers, grammar| writers.redact(grammar),
    });
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        Self::key(self)
    }
    fn is_valid(&self) -> bool {
        Self::is_valid(self)
    }
}

impl SubscriptionWriters {
    /// The first row is about the subscription itself. It has another name, or none, if somebody changed it meanwhile.
    pub fn decode(
        subscription: StoppedSubscription,
        rows: &[impl NativeRow],
        grammar: &GrammarProfile,
    ) -> Result<(Self, StateSourceCoverage)> {
        let [asked, others @ ..] = rows else { return Err(locate_error!(invalid())) };
        if required(asked, "kind")? != "asked" {
            return Err(locate_error!(invalid()));
        }
        if optional(asked, "subscription") != Some(subscription.name.as_str()) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let observed_at = canonical_time(required(asked, "observed")?)?;
        let mut read = Self { subscription, observed_at, sessions: vec![], subscriptions: vec![] };
        for row in others.iter().take(MAX_SUBSCRIPTION_WRITERS) {
            match required(row, "kind")? {
                "session" => read.sessions.push(WritingSession::decode(row, grammar)?),
                "subscription" => read.subscriptions.push(OtherSubscription {
                    name: required(row, "subscription")?.to_owned(),
                    is_enabled: required(row, "enabled")? == "true",
                    tables: SharedTables::decode(row)?,
                }),
                _ => return Err(locate_error!(invalid())),
            }
        }
        let is_whole = others.len() <= MAX_SUBSCRIPTION_WRITERS;
        let part = (!is_whole).then_some(SourcePart::FirstRows { of: None });
        let coverage = StateSourceCoverage::collected(SUBSCRIPTION_WRITERS_SOURCE.into(), 1).with_part(part);
        if read.is_valid() { Ok((read, coverage)) } else { Err(locate_error!(invalid())) }
    }

    pub fn is_valid(&self) -> bool {
        let is_session = |writer: &WritingSession| {
            writer.session.id.parse::<u32>().is_ok_and(|pid| pid > 0)
                && writer.session.is_valid()
                && ObservationBounds::new(&writer.session.generation, &self.observed_at).is_some()
                && ObservationBounds::new(&writer.transaction_began_at, &self.subscription.counted_at).is_some()
                && writer.client.is_valid()
                && writer.subscription.as_deref().is_none_or(valid_evidence_key)
                && writer.tables.is_valid()
        };
        self.subscription.is_valid()
            && ObservationBounds::new(&self.subscription.counted_at, &self.observed_at).is_some()
            && self.sessions.len() + self.subscriptions.len() <= MAX_SUBSCRIPTION_WRITERS
            && self.sessions.iter().all(is_session)
            && self.subscriptions.iter().all(|other| valid_evidence_key(&other.name) && other.tables.is_valid())
    }

    /// Everybody stays named. Only what their statements compare with, and a password in a name, go.
    pub fn redact(&mut self, grammar: &GrammarProfile) {
        for writer in &mut self.sessions {
            writer.client.hide_secrets();
            if let Some(statement) = &mut writer.statement {
                statement.redact_for_grammar(grammar);
            }
        }
    }

    pub fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>) {
        for (index, writer) in self.sessions.iter().enumerate() {
            if let Some(statement) = &writer.statement {
                fields.add(DefinitionContentKind::Sql, format_args!("sessions/{index}/statement"), statement);
            }
        }
    }

    pub fn key(&self) -> Result<String> {
        culprit_model::Digest::id(&("postgres-subscription-writers-v1", &self.subscription, &self.observed_at))
            .map(culprit_model::Digest::into_string)
            .map_err(|_| locate_error!(invalid()))
    }

    /// Whether this capture is the read that it says it is.
    pub fn matches_read(&self, execution: &NativeReadContext) -> bool {
        self.is_valid()
            && execution.target.engine() == crate::ID
            && ObservationBounds::new(&execution.observed_from, &execution.observed_until)
                .is_some_and(|read| read.contains(&self.observed_at))
    }
}

fn optional<'a>(row: &'a impl NativeRow, name: &str) -> Option<&'a str> {
    row.value(name).flatten()
}

fn required<'a>(row: &'a impl NativeRow, name: &str) -> Result<&'a str> {
    optional(row, name).ok_or_else(|| locate_error!(invalid()))
}

fn number(row: &impl NativeRow, name: &str) -> Result<u32> {
    required(row, name)?.parse().map_err(|_| locate_error!(invalid()))
}
