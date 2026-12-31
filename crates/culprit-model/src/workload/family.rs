//! One statement that its source recorded under several IDs, each with its own calls and time.
//!
//! A source can give a statement another ID for each procedure that has it, each batch that sends it, each set of
//! connection settings or each user. Nothing in the ID says that they belong together, so a statement that costs most
//! of an hour can look like many that cost little.
//!
//! These types only hold what was found. `culprit-checks` decides which queries are one statement, and asks the engine
//! what its hashes and keys mean.
use super::{
    OneOfBoth, RecordedTotals,
    share::{OmittedStatements, WorkMeasure},
    sum_of,
};
use crate::{
    NativeValue, TelemetryInterval,
    identity::{NativePlanIdentity, NativeQueryIdentity},
    native_counters::MAX_EXACT_COUNT,
    request_code::NameLookup,
    valid_digest,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ts_rs::TS;

/// A family names its costliest queries. The others stay in its sums.
pub const MAX_FAMILY_MEMBERS: usize = 16;
pub const MAX_FAMILY_PERIODS: usize = 24;

/// One query in one interval, as its source recorded it. Nobody decided yet which statement it is.
#[derive(Clone, Debug)]
pub struct RecordedQuery<'a> {
    pub query: &'a NativeQueryIdentity,
    /// What else the source recorded with the definition.
    pub context: &'a BTreeMap<String, NativeValue>,
    /// `None` until the source delivered it.
    pub text: Option<&'a str>,
    /// Empty when the source keeps no plans.
    pub plans: Vec<&'a NativePlanIdentity>,
    pub work: RecordedWork,
}

/// The work of a query of which nobody knows the text, or whether it's one of the application.
#[derive(Clone, Debug)]
pub struct UndescribedQuery<'a> {
    /// `None` if the source didn't even name it.
    pub query: Option<&'a NativeQueryIdentity>,
    pub work: RecordedWork,
    /// Others called it, so its work is in theirs too.
    pub is_nested: bool,
}

/// Everything that a source recorded for the application's statements in one closed interval.
pub struct RecordedInterval<'a> {
    pub whole: RecordedPeriod,
    pub queries: Vec<RecordedQuery<'a>>,
    /// The queries that the source counted without their definition.
    pub undescribed: Vec<UndescribedQuery<'a>>,
    /// The statements of which the read has only the sum.
    pub unlisted: Option<OmittedStatements>,
}

/// What a source recorded of one or more statements in a period.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct RecordedWork {
    pub extent: WorkExtent,
    pub calls: f64,
    pub elapsed_ms: Option<f64>,
    /// The longest single run, to tell a statement that is always slow from one that sometimes is.
    pub longest_ms: Option<f64>,
    /// The same of those that ended normally. The time limit of a client doesn't say how long a statement needs.
    pub longest_normal_ms: Option<f64>,
    /// How many of the calls were cancelled or ended with an error.
    pub failed_calls: Option<f64>,
    pub cpu_ms: Option<f64>,
    pub totals: RecordedTotals,
    /// The measures of which some rows of the source had no number that can be right. How much it was altogether isn't
    /// known, so [`Self::amount`] has nothing for them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<UnreadWork>>", optional)]
    pub unread: Vec<UnreadWork>,
}

/// A measure that a part of the rows has no number for.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct UnreadWork {
    pub measure: WorkMeasure,
    /// So many rows have none.
    pub rows: u32,
    /// What the other rows add up to. It was at least that much.
    pub known: f64,
}

/// Whether the source can have lost a part of the work.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum WorkExtent {
    Exact,
    /// Its counters were removed or reset in the period, or that can't be ruled out.
    AtLeast,
}

impl RecordedWork {
    /// Nothing ran yet, so each sum starts at zero.
    pub fn nothing() -> Self {
        Self {
            extent: WorkExtent::Exact,
            calls: 0.0,
            elapsed_ms: Some(0.0),
            longest_ms: Some(0.0),
            longest_normal_ms: Some(0.0),
            failed_calls: Some(0.0),
            cpu_ms: Some(0.0),
            totals: RecordedTotals::nothing(),
            unread: Vec::new(),
        }
    }

    /// Add other work that isn't part of this one. A sum with an unknown part is unknown.
    pub fn add(&mut self, other: &Self) {
        self.calls += other.calls;
        self.combine(other, sum_of);
    }

    /// Keep the larger amount of each kind. It's unknown if one of the two is.
    pub fn raise_to(&mut self, other: &Self) {
        self.calls = self.calls.max(other.calls);
        self.combine(other, |one, other| Some(one.max(other)));
    }

    /// Everything but the runs.
    fn combine(&mut self, other: &Self, both: OneOfBoth) {
        self.unread = self.unread_of_both(other, both);
        let one = |own: Option<f64>, other: Option<f64>| both(own?, other?);
        self.extent = self.extent.max(other.extent);
        self.elapsed_ms = one(self.elapsed_ms, other.elapsed_ms);
        self.longest_ms = longer(self.longest_ms, other.longest_ms);
        self.longest_normal_ms = longer(self.longest_normal_ms, other.longest_normal_ms);
        self.failed_calls = one(self.failed_calls, other.failed_calls);
        self.cpu_ms = one(self.cpu_ms, other.cpu_ms);
        self.totals.combine(&other.totals, both);
    }

    /// A measure that one of the two doesn't have at all isn't listed. Then the other one says nothing about both.
    fn unread_of_both(&self, other: &Self, both: OneOfBoth) -> Vec<UnreadWork> {
        let measures: BTreeSet<_> = self.unread.iter().chain(&other.unread).map(|one| one.measure).collect();
        let together = measures.into_iter().filter_map(|measure| {
            let (one, other) = (self.at_least(measure)?, other.at_least(measure)?);
            Some(UnreadWork { rows: one.rows.saturating_add(other.rows), known: both(one.known, other.known)?, ..one })
        });
        together.collect()
    }

    /// What is certain of a measure, and how many rows can add to it. `None` when the source doesn't have the measure.
    pub fn at_least(&self, measure: WorkMeasure) -> Option<UnreadWork> {
        let unread = self.unread.iter().find(|one| one.measure == measure).copied();
        unread.or_else(|| Some(UnreadWork { measure, rows: 0, known: self.amount(measure)? }))
    }

    pub fn is_valid(&self) -> bool {
        self.calls.fract() == 0.0
            && (0.0..=MAX_EXACT_COUNT as f64).contains(&self.calls)
            && self.failed_calls.is_none_or(|failed| failed.fract() == 0.0 && (0.0..=self.calls).contains(&failed))
            && [self.elapsed_ms, self.longest_ms, self.longest_normal_ms, self.cpu_ms]
                .into_iter()
                .flatten()
                .all(|ms| ms.is_finite() && ms >= 0.0)
            && self.unread.is_sorted_by(|one, next| one.measure < next.measure)
            && self.unread.iter().all(|one| one.rows > 0 && one.known.is_finite() && one.known >= 0.0)
    }
}

/// `None` if one of them isn't known, because it can be the longer one.
pub(crate) fn longer(one: Option<f64>, other: Option<f64>) -> Option<f64> {
    one.zip(other).map(|(one, other)| one.max(other))
}

/// Why these queries are one statement.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum FamilyBasis {
    /// They have the same text, and the same hash if the source keeps one.
    VerifiedDefinition,
    /// They have the same hash, but it isn't known whether they have the same text and mean the same tables. They may be
    /// different statements.
    QueryHashOnly,
}

/// Why a source gives the queries of one statement different IDs.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum FamilyDifference {
    /// The batch that sent the statement.
    Batch,
    /// The procedure, function or trigger that has it.
    Object,
    /// The declared types and lengths of its parameters.
    Parameters,
    /// The connection settings that it was compiled with.
    Settings,
    /// The user who ran it.
    User,
    /// Whether another statement called it. The time of such a call is in the time of its caller too.
    Nesting,
}

/// Names one statement, whatever IDs its source gives it in its procedures, batches and hours. It comes from what one
/// interval says about the statement alone, so two IDs from any two intervals can be compared.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, crate::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = crate)]
pub enum StatementId {
    /// Two texts can share a hash, so it takes both.
    HashAndText {
        hash: String,
        /// Where its names are looked up, if the source's hash doesn't depend on that.
        schema: Option<String>,
        text_digest: String,
    },
    /// All that's known is the hash. The text is missing, or nobody recorded where its names are looked up. It can be
    /// any statement with this hash, or several.
    HashOnly { hash: String, schema: Option<String> },
    /// Its source keeps no hash.
    Text { schema: String, text_digest: String },
}

impl StatementId {
    /// What a reader can look it up by in its source: the hash, or the digest of its text where the source keeps none.
    pub fn label(&self) -> &str {
        match self {
            Self::HashAndText { hash, .. } | Self::HashOnly { hash, .. } => hash,
            Self::Text { text_digest, .. } => text_digest,
        }
    }

    fn is_valid(&self, text: Option<&str>) -> bool {
        match self {
            Self::HashAndText { hash, text_digest, .. } => !hash.is_empty() && text == Some(text_digest),
            Self::HashOnly { hash, .. } => !hash.is_empty() && text.is_none(),
            Self::Text { text_digest, .. } => text == Some(text_digest),
        }
    }
}

/// The ID under which a statement goes on from hour to hour. It's another one than its own if an hour before didn't know
/// its text, or if this one doesn't.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, crate::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = crate)]
pub enum FollowedAs {
    Statement {
        id: StatementId,
    },
    /// More than one statement can have this hash, and nobody knows which of them it is. So it's none of them.
    OneOfSeveral,
}

impl FollowedAs {
    pub fn is(&self, id: &StatementId) -> bool {
        matches!(self, Self::Statement { id: own } if own == id)
    }
}

/// A statement with one query is a family of one.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct StatementFamily {
    pub id: StatementId,
    pub basis: FamilyBasis,
    /// Of the text without its values, comments and line breaks.
    pub text_digest: Option<String>,
    pub differs_in: BTreeSet<FamilyDifference>,
    /// Another statement called at least one of its queries, so a part of its work is in the work of its caller too.
    pub also_in_callers: bool,
    /// The ones with the most time first.
    pub members: Vec<FamilyMember>,
    pub omitted: Option<OmittedMembers>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct FamilyMember {
    pub query: NativeQueryIdentity,
    /// The procedure, function or trigger that has it.
    pub object: Option<String>,
    /// How to see the name of the object, if the login of the reader may not.
    pub object_lookup: Option<NameLookup>,
    pub plans: Vec<NativePlanIdentity>,
    pub periods: Vec<RecordedPeriod>,
}

/// The queries of the family that aren't listed.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct OmittedMembers {
    pub members: u32,
    pub periods: Vec<RecordedPeriod>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct RecordedPeriod {
    /// The source's own interval, so the same hour never counts twice. In a long window, several of them that follow
    /// each other are one period.
    pub interval: TelemetryInterval,
    /// The work is from so many of the source's intervals.
    pub intervals: u32,
    pub work: RecordedWork,
}

impl StatementFamily {
    pub fn is_valid(&self) -> bool {
        let mut queries = Vec::new();
        self.id.is_valid(self.text_digest.as_deref())
            && match self.basis {
                FamilyBasis::VerifiedDefinition => self.text_digest.as_deref().is_some_and(valid_digest),
                FamilyBasis::QueryHashOnly => self.text_digest.is_none(),
            }
            && (1..=MAX_FAMILY_MEMBERS).contains(&self.members.len())
            && self.members.iter().all(|member| {
                let new = !queries.contains(&&member.query);
                queries.push(&member.query);
                new && member.query.is_valid() && valid_periods(&member.periods)
            })
            && self.omitted.as_ref().is_none_or(|rest| rest.members > 0 && valid_periods(&rest.periods))
    }

    /// What each of its queries did in each interval, also the ones that aren't listed.
    pub fn periods(&self) -> impl Iterator<Item = &RecordedPeriod> {
        let listed = self.members.iter().flat_map(|member| &member.periods);
        listed.chain(self.omitted.iter().flat_map(|rest| &rest.periods))
    }

    pub fn work(&self) -> RecordedWork {
        let mut sum = RecordedWork::nothing();
        self.periods().for_each(|period| sum.add(&period.work));
        sum
    }
}

impl RecordedPeriod {
    pub fn one(interval: TelemetryInterval, work: RecordedWork) -> Self {
        Self { interval, intervals: 1, work }
    }

    pub fn is_valid(&self) -> bool {
        !self.interval.native_id.is_empty() && self.intervals > 0 && self.work.is_valid()
    }
}

fn valid_periods(periods: &[RecordedPeriod]) -> bool {
    let mut intervals = BTreeSet::new();
    (1..=MAX_FAMILY_PERIODS).contains(&periods.len())
        && periods.iter().all(|period| intervals.insert(&period.interval.native_id) && period.is_valid())
}

#[cfg(test)]
mod tests;
