//! Declared and completed snapshot framing. A dataset selects its own delivery streams.
use std::collections::BTreeSet;

use culprit_model::{
    ObservationBounds, Result, UnplacedAnswer, UtcInstant,
    coverage::{
        HiddenRows, HiddenStart, OtherMembers, SourceFailure, SourcePart, SourceState, StateSourceCoverage,
        UnreadAnswer, UnreadCount,
    },
    parse_utc_instant,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    CollectionBudget, CollectionStop, CollectionTarget, NativeReadContext, ObservationFrame, SourcePartition,
    TelemetryStream, activity::MOST_SESSIONS, capture::MAX_SNAPSHOT_SOURCES, subject::same_time, valid_key,
};

/// Original evidence bound to its source, independent of how the driver streams a page.
#[derive(Clone)]
pub struct SnapshotRecord<R> {
    pub source: String,
    pub record: R,
    pub complete_scope: bool,
}
impl<R> SnapshotRecord<R> {
    /// Bind one observed row without changing its native source or scope.
    pub fn bind<T>(self, bind_row: impl FnOnce(&str, R) -> Result<T>) -> Result<SnapshotRecord<T>> {
        let record = bind_row(&self.source, self.record)?;
        Ok(SnapshotRecord { source: self.source, record, complete_scope: self.complete_scope })
    }
}

/// The source owner qualifies coverage after observing the native rows.
pub enum SnapshotScope {
    /// The source has answered. What it lacks is in one of these reasons, so nobody can leave something out in silence.
    Available {
        source: String,
        failure: Option<SourceFailure>,
        unread_counts: Vec<UnreadCount>,
        /// Set when the read ended before the source did, or started where an earlier one had ended.
        part: Option<SourcePart>,
        /// Set when nobody could say the SQL of its statements. The rows are complete without it.
        unread_texts: Option<UnreadAnswer>,
        /// Set when the server doesn't show how often it used the indexes in the rows. They are complete without that.
        unread_use: Option<Box<culprit_model::error::SourceRefusal>>,
        /// Set when each member of the cluster keeps the counts of these rows for itself.
        other_members: Option<OtherMembers>,
        /// Set when the server may have left out rows, and nobody knows whether the login has the right to see them all.
        unproven_right: Option<&'static str>,
        /// Set when nobody could say which run of the server the rows are from. Every row is there.
        unplaced: Option<Box<UnplacedAnswer>>,
        /// Set when the server hides only when it was started.
        hidden_start: Option<Box<HiddenStart>>,
        /// Set where nothing else tells the collector when this server was started.
        server_started_at: Option<Box<UtcInstant>>,
    },
    NotApplicable {
        source: String,
    },
    Unavailable {
        source: String,
        failure: SourceFailure,
    },
}
impl SnapshotScope {
    pub fn complete(source: impl Into<String>) -> Self {
        Self::Available {
            source: source.into(),
            failure: None,
            unread_counts: Vec::new(),
            part: None,
            unread_texts: None,
            unread_use: None,
            other_members: None,
            unproven_right: None,
            unplaced: None,
            hidden_start: None,
            server_started_at: None,
        }
    }
    /// The server may have left out rows of this source and said nothing.
    pub fn without_hidden(mut self, hidden: Option<HiddenRows>) -> Self {
        if let (Self::Available { failure, unproven_right, .. }, Some(hidden)) = (&mut self, hidden) {
            *unproven_right = hidden.unproven_right();
            *failure = failure.take().or_else(|| hidden.failure());
        }
        self
    }
    /// Whether every row of the source is there, and it's known which server they are from.
    pub fn is_whole(&self) -> bool {
        match self {
            Self::Available { failure, part, unproven_right, unplaced, .. } => {
                let lacks_a_part = part.as_ref().is_some_and(SourcePart::leaves_something_out);
                failure.is_none() && !lacks_a_part && unproven_right.is_none() && unplaced.is_none()
            }
            Self::NotApplicable { .. } | Self::Unavailable { .. } => false,
        }
    }
    pub fn source(&self) -> &str {
        match self {
            Self::Available { source, .. } | Self::NotApplicable { source } | Self::Unavailable { source, .. } => {
                source
            }
        }
    }
}
/// Evidence from the final identity check on the same source.
pub struct SnapshotRecheck<S> {
    pub unchanged: bool,
    pub observed_until: String,
    /// Final native owner for a declared ordinary acquisition, SourceRead or explicitly supported local catalog.
    /// It never supplies a global data namespace or a historical executor.
    pub execution: Option<Box<NativeReadContext>>,
    pub settings_context: Option<S>,
    pub scopes: Vec<SnapshotScope>,
}

impl<S> SnapshotRecheck<S> {
    /// A changed native owner cannot establish completion or authorize a retained row.
    pub fn changed() -> Self {
        Self {
            unchanged: false,
            observed_until: String::new(),
            execution: None,
            settings_context: None,
            scopes: vec![],
        }
    }
}

/// The first stream carries the snapshot's counted rows. Additional streams carry supporting evidence.
pub trait SnapshotStreams {
    fn snapshot_streams(&self) -> &'static [TelemetryStream];
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum TelemetryCollection<D> {
    QueryHistory,
    ResourceHistory,
    DeadlockHistory,
    Activity,
    Diagnostics,
    DerivedDiagnosis,
    CollectorConnections,
    Snapshot(D),
}
impl<D> TelemetryCollection<D> {
    /// What one read may take if nobody configured a budget. Only a poll takes more rows than the others, as many as its
    /// list of sessions may have.
    pub fn standard_budget(&self) -> CollectionBudget {
        match self {
            Self::Activity => CollectionBudget { max_snapshot_rows: MOST_SESSIONS, ..CollectionBudget::default() },
            _ => CollectionBudget::default(),
        }
    }
}
impl<D: SnapshotStreams> TelemetryCollection<D> {
    /// Local synthesis is sealed through the canonical path, never enrolled or acquired by a native provider.
    pub fn is_local_output(self) -> bool {
        matches!(self, Self::Diagnostics | Self::DerivedDiagnosis | Self::CollectorConnections)
    }
    pub fn streams(self) -> &'static [TelemetryStream] {
        match self {
            Self::QueryHistory => &[
                TelemetryStream::QueryRuntime,
                TelemetryStream::QueryWaits,
                TelemetryStream::QueryDefinitions,
                TelemetryStream::PlanDefinitions,
            ],
            Self::ResourceHistory => &[TelemetryStream::ResourceSamples],
            Self::DeadlockHistory => &[TelemetryStream::DeadlockEvents],
            Self::Activity => &[TelemetryStream::ActivityObservations],
            Self::CollectorConnections => &[TelemetryStream::CollectorConnections],
            Self::Diagnostics => &[TelemetryStream::OperationalSamples, TelemetryStream::DiagnosticCheckpoints],
            Self::DerivedDiagnosis => {
                &[TelemetryStream::DerivedIncidents, TelemetryStream::DerivedFindings, TelemetryStream::DerivedChanges]
            }
            Self::Snapshot(dataset) => dataset.snapshot_streams(),
        }
    }
    pub fn source_streams(self) -> &'static [TelemetryStream] {
        self.streams()
    }
}

/// Declares admissible native sources before a paged read knows its final counts or observation end.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct PagedSnapshotDescription<D> {
    pub dataset: D,
    pub observed_from: String,
    pub sources: Vec<String>,
}
impl<D> PagedSnapshotDescription<D> {
    pub fn is_valid(&self) -> bool {
        let mut names = BTreeSet::new();
        !self.sources.is_empty()
            && self.sources.len() <= MAX_SNAPSHOT_SOURCES
            && self.sources.iter().all(|name| valid_key(name) && names.insert(name))
            && parse_utc_instant(&self.observed_from).is_ok()
    }
}

impl<D: SnapshotStreams> PagedSnapshotDescription<D> {
    pub fn accepts(&self, stream: TelemetryStream, source: &str) -> bool {
        self.dataset.snapshot_streams().first() == Some(&stream) && self.sources.iter().any(|name| name == source)
    }
}

impl<D: PartialEq> PagedSnapshotDescription<D> {
    pub fn accepts_completion(&self, completion: &StateSnapshotDescription<D>) -> bool {
        self.is_valid()
            && completion.is_valid()
            && self.dataset == completion.dataset
            && same_time(&self.observed_from, &completion.observed_from)
            && self.sources.iter().collect::<BTreeSet<_>>()
                == completion.sources.iter().map(|source| &source.source).collect::<BTreeSet<_>>()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct StateSnapshotDescription<D> {
    pub dataset: D,
    pub observed_from: String,
    pub observed_until: String,
    pub records: u32,
    pub sources: Vec<StateSourceCoverage>,
}
impl<D> StateSnapshotDescription<D> {
    /// When the server that was read started, if one of the sources says it.
    pub fn server_started_at(&self) -> Option<&UtcInstant> {
        self.sources.iter().find_map(|source| started_before(source, &self.observed_until))
    }

    /// Whether a database without a replay gets its changes from restored backups, if its server said so.
    pub fn gets_restores(&self) -> Option<bool> {
        self.sources.iter().find_map(|source| source.gets_restores)
    }

    /// Whether the copy of the database that was read is the only one that takes writes.
    pub fn is_from_only_writer(&self) -> bool {
        self.sources.iter().any(|source| source.only_writer)
    }

    /// The header of a read that brought this many rows between two moments. Every reader counts them here, because a
    /// number that doesn't fit has to stop the capture. Cut off, it would say that a large read saw almost nothing.
    pub fn of_rows(
        dataset: D,
        [observed_from, observed_until]: [String; 2],
        rows: usize,
        sources: Vec<StateSourceCoverage>,
    ) -> Result<Self> {
        let records = u32::try_from(rows).map_err(|_| CollectionStop::InvalidPage.error())?;
        Ok(Self { dataset, observed_from, observed_until, records, sources })
    }

    /// One source owns this entire observation. Keep its stopped state even when no rows fit.
    pub fn single_source(dataset: D, context: &NativeReadContext, coverage: StateSourceCoverage) -> Result<Self> {
        let snapshot = Self {
            dataset,
            observed_from: context.observed_from.clone(),
            observed_until: context.observed_until.clone(),
            records: coverage.records,
            sources: vec![coverage],
        };
        if !snapshot.is_valid() {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(snapshot)
    }

    /// Bind the native snapshot clock to the observed owner and role. This assembles the
    /// context without recursively validating the enclosing source or inferring missing facts.
    pub fn read_context(
        &self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        database_writable: Option<bool>,
    ) -> NativeReadContext {
        NativeReadContext {
            target: target.clone(),
            partition: partition.clone(),
            observed_from: self.observed_from.clone(),
            observed_until: self.observed_until.clone(),
            database_writable,
        }
    }

    /// Native population coverage is independent of successful capture, ingestion and warehouse readback.
    pub fn coverage_state(&self) -> Result<SourceState> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        let any = |state| self.sources.iter().any(|source| source.state == state);
        let observed = any(SourceState::Collected) || any(SourceState::Empty);
        Ok(if any(SourceState::Partial) || any(SourceState::Unavailable) && observed {
            SourceState::Partial
        } else if any(SourceState::Unavailable) {
            SourceState::Unavailable
        } else if any(SourceState::Collected) {
            SourceState::Collected
        } else if any(SourceState::Empty) {
            SourceState::Empty
        } else {
            SourceState::NotApplicable
        })
    }

    pub fn observation_bounds(&self) -> Option<ObservationBounds> {
        ObservationBounds::new(&self.observed_from, &self.observed_until)
    }

    pub fn is_valid(&self) -> bool {
        self.observation_bounds().is_some() && valid_coverage(self.records, &self.sources)
    }

    /// The enclosing collection limits the aggregate read. Check the bound before copying the source inventory.
    pub fn observation_frame(&self) -> Result<ObservationFrame> {
        if self.records > CollectionBudget::upper_limits().max_snapshot_rows || !self.is_valid() {
            return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
        }
        Ok(ObservationFrame::Snapshot {
            observed_from: UtcInstant::parse(&self.observed_from)?,
            observed_until: UtcInstant::parse(&self.observed_until)?,
            records: self.records,
            sources: self.sources.clone(),
        })
    }
}

impl<D: SnapshotStreams> StateSnapshotDescription<D> {
    pub fn accepts(&self, stream: TelemetryStream, source_key: &str) -> bool {
        self.dataset.snapshot_streams().first() == Some(&stream)
            && self
                .sources
                .iter()
                .any(|source| source.source == source_key && source.records <= self.records && source.admits_row())
    }
}

pub(super) fn valid_coverage(records: u32, sources: &[StateSourceCoverage]) -> bool {
    let mut names = BTreeSet::new();
    !sources.is_empty()
        && sources.len() <= MAX_SNAPSHOT_SOURCES
        && sources.iter().all(|source| source.is_valid() && names.insert(source.source.as_str()))
        && sources.iter().map(|source| u64::from(source.records)).sum::<u64>() == u64::from(records)
}

/// When the server of this read started. A clock that went back can put the start after the read, and then it proves nothing.
pub(crate) fn started_before<'a>(source: &'a StateSourceCoverage, read_at: &str) -> Option<&'a UtcInstant> {
    let started = source.server_started_at.as_ref()?;
    UtcInstant::parse(read_at).is_ok_and(|read_at| *started <= read_at).then_some(started)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::coverage::{ListedTables, WhyPartial};

    fn completed() -> StateSnapshotDescription<String> {
        StateSnapshotDescription {
            dataset: "inventory".into(),
            observed_from: "2020-01-01T01:00:00.123456789+01:00".into(),
            observed_until: "2020-01-01T00:00:01Z".into(),
            records: 2,
            sources: vec![
                StateSourceCoverage::collected("catalog".into(), 2),
                StateSourceCoverage::observed("usage".into(), 0, false),
            ],
        }
    }

    /// A start that proves a restart ends incidents, so a clock that was put back may not make one up.
    #[test]
    fn a_server_started_before_it_answered() {
        let started = |at: &str| {
            let started = UtcInstant::parse(at).unwrap();
            let source = StateSourceCoverage::collected("server".into(), 1).with_server_start(Some(started.clone()));
            started_before(&source, "2026-10-01T10:00:00Z").is_some_and(|read| *read == started)
        };
        assert!(started("2026-10-01T09:59:59Z") && started("2026-10-01T10:00:00Z"));
        assert!(!started("2026-10-01T10:00:01Z"));
        let silent = StateSourceCoverage::collected("server".into(), 1);
        assert!(started_before(&silent, "2026-10-01T10:00:00Z").is_none());
    }

    /// The sessions of a list share one page for their statements. A longer list would leave each of them less than a
    /// question about its request takes along.
    #[test]
    fn without_a_budget_only_a_poll_lists_every_session_and_each_has_room_for_its_statement() {
        let poll = TelemetryCollection::<String>::Activity.standard_budget();
        assert_eq!(poll.max_snapshot_rows, MOST_SESSIONS);
        assert!((poll.page_bytes / MOST_SESSIONS) as usize >= crate::activity::MAX_QUESTION_TEXT_BYTES);
        assert_eq!(crate::monitor::ActivityMonitorOptions::default().budget, poll, "a monitor only polls");
        let same = CollectionBudget { max_snapshot_rows: 500, ..poll };
        for other in [
            TelemetryCollection::Snapshot("inventory".to_owned()),
            TelemetryCollection::QueryHistory,
            TelemetryCollection::ResourceHistory,
            TelemetryCollection::DeadlockHistory,
        ] {
            assert_eq!(other.standard_budget(), same, "{other:?}");
        }
    }

    /// What lacks nothing is whole, and each reason against that is told. A table that came and went lacks nobody.
    #[test]
    fn a_source_is_whole_only_if_nothing_speaks_against_it() {
        let with = |change: fn(&mut SnapshotScope)| {
            let mut scope = SnapshotScope::complete("notes");
            change(&mut scope);
            scope.is_whole()
        };
        macro_rules! set {
            ($field:ident = $value:expr) => {
                with(|scope| match scope {
                    SnapshotScope::Available { $field, .. } => *$field = $value,
                    _ => panic!("the read has an answer"),
                })
            };
        }
        assert!(with(|_| ()));
        assert!(!set!(failure = Some(SourceFailure::missing(&["SEE NOTES"]))));
        assert!(!set!(unproven_right = Some("SEE NOTES")));
        assert!(!set!(
            unplaced = Some(Box::new(UnplacedAnswer { missing: "server".into(), product: None, right: None }))
        ));
        assert!(!set!(part = Some(SourcePart::Because(WhyPartial::LeftOut))));
        assert!(set!(part = Some(SourcePart::Tables(ListedTables::Without { gone: vec!["orders".into()] }))));
        assert!(!SnapshotScope::NotApplicable { source: "notes".into() }.is_whole());
        let failure = SourceFailure::missing(&["SEE NOTES"]);
        assert!(!SnapshotScope::Unavailable { source: "notes".into(), failure }.is_whole());
    }

    #[test]
    fn a_page_whose_server_may_have_left_out_rows_is_not_complete() {
        let said = |scope: SnapshotScope| match scope {
            SnapshotScope::Available { .. } if scope.is_whole() => (true, None, None),
            SnapshotScope::Available { failure, unproven_right, .. } => (false, failure, unproven_right),
            _ => panic!("the read has an answer"),
        };
        let lacks = Some(HiddenRows::Lacks("SEE NOTES"));
        let right = SourceFailure::missing(&["SEE NOTES"]);
        assert_eq!(said(SnapshotScope::complete("notes").without_hidden(None)), (true, None, None));
        assert_eq!(said(SnapshotScope::complete("notes").without_hidden(lacks)), (false, Some(right), None));
        let not_known = SnapshotScope::complete("notes").without_hidden(Some(HiddenRows::NotKnown("SEE NOTES")));
        assert_eq!(said(not_known), (false, None, Some("SEE NOTES")));
        let elsewhere = SnapshotScope::NotApplicable { source: "notes".into() }.without_hidden(lacks);
        assert!(matches!(elsewhere, SnapshotScope::NotApplicable { .. }), "a server without the view hides nothing");
    }

    #[test]
    fn a_number_of_rows_that_does_not_fit_stops_the_capture() {
        let StateSnapshotDescription { dataset, observed_from, observed_until, records, sources } = completed();
        let header = |rows| {
            let observed = [observed_from.clone(), observed_until.clone()];
            StateSnapshotDescription::of_rows(dataset.clone(), observed, rows, sources.clone())
        };
        assert_eq!(header(records as usize).unwrap(), completed());
        assert_eq!(header(u32::MAX as usize).unwrap().records, u32::MAX);
        let error = header(u32::MAX as usize + 1).unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
    }

    #[test]
    fn a_completed_snapshot_round_trips_without_upgrading_partial_coverage() {
        let snapshot = completed();
        let wire = serde_json::to_value(&snapshot).unwrap();
        assert_eq!(wire["dataset"], "inventory");
        assert_eq!(wire["observed_from"], snapshot.observed_from);
        let decoded: StateSnapshotDescription<String> = serde_json::from_value(wire).unwrap();
        assert_eq!(decoded, snapshot);
        assert_eq!(decoded.coverage_state().unwrap(), SourceState::Partial);
        let frame = decoded.observation_frame().unwrap();
        frame.validate().unwrap();
        let ObservationFrame::Snapshot { observed_from, records, sources, .. } = frame else { panic!() };
        assert!(same_time(observed_from.as_str(), &snapshot.observed_from));
        assert_eq!(records, snapshot.records);
        assert_eq!(sources, snapshot.sources);
    }

    #[test]
    fn captured_observation_round_trips_the_exact_header_scope_and_coverage_without_a_roster() {
        use crate::source_observation::{SourceObservation, SourceObservationEnvelope};
        type Capture = SourceObservation<String, (), String, (), (), String>;

        let plain = Capture::plain_snapshot(completed());
        let wire = serde_json::to_value(&plain).unwrap();
        assert_eq!(wire, serde_json::json!({"kind":"snapshot","data":{"snapshot":completed()}}));
        let scoped = Capture::engine_snapshot(completed(), "local");
        let focused = Capture::focused_request(completed(), String::from("captured"));
        for capture in [plain, scoped, focused] {
            let wire = serde_json::to_vec(&capture).unwrap();
            let decoded: Capture = serde_json::from_slice(&wire).unwrap();
            assert_eq!(decoded, capture);
            assert_eq!(serde_json::to_vec(&decoded).unwrap(), wire);
            let SourceObservationEnvelope::StateSnapshot(snapshot) = decoded.envelope() else { panic!() };
            assert_eq!(snapshot.coverage_state().unwrap(), SourceState::Partial);
        }
    }

    #[test]
    fn a_zero_row_partial_source_cannot_borrow_a_row_from_a_peer_or_from_its_page_declaration() {
        struct Inventory;
        impl SnapshotStreams for Inventory {
            fn snapshot_streams(&self) -> &'static [TelemetryStream] {
                &[TelemetryStream::OperationalSamples]
            }
        }
        let StateSnapshotDescription { observed_from, observed_until, records, sources, .. } = completed();
        let pages = PagedSnapshotDescription {
            dataset: Inventory,
            sources: vec!["usage".into(), "catalog".into()],
            observed_from: observed_from.clone(),
        };
        let mut snapshot =
            StateSnapshotDescription { dataset: Inventory, observed_from, observed_until, records, sources };
        let stream = TelemetryStream::OperationalSamples;
        assert!(pages.accepts(stream, "usage"));
        assert_eq!(snapshot.coverage_state().unwrap(), SourceState::Partial);
        assert!(snapshot.accepts(stream, "catalog"));
        assert!(!snapshot.accepts(stream, "usage"));

        snapshot.records = 0;
        snapshot.sources.remove(0);
        assert_eq!(snapshot.coverage_state().unwrap(), SourceState::Partial);
        assert!(!snapshot.accepts(stream, "usage"));

        snapshot.records = 1;
        snapshot.sources[0].records = 1;
        assert_eq!(snapshot.coverage_state().unwrap(), SourceState::Partial);
        assert!(snapshot.accepts(stream, "usage"));
        assert!(!snapshot.accepts(stream, "catalog"));
        assert!(!snapshot.accepts(TelemetryStream::SettingObservations, "usage"));
    }

    #[test]
    fn page_completion_requires_the_same_instant_and_exact_source_set() {
        let mut snapshot = completed();
        let mut declaration = PagedSnapshotDescription {
            dataset: snapshot.dataset.clone(),
            observed_from: "2020-01-01T00:00:00.123456789Z".into(),
            sources: vec!["usage".into(), "catalog".into()],
        };
        assert!(declaration.accepts_completion(&snapshot));
        snapshot.sources[1].source = "other".into();
        assert!(!declaration.accepts_completion(&snapshot));
        snapshot.sources[1].source = "catalog".into();
        assert!(snapshot.observation_frame().is_err());
        let mut snapshot = completed();
        declaration.observed_from = "2020-01-01T00:00:00.1234567891Z".into();
        snapshot.observed_from = declaration.observed_from.clone();
        assert!(!declaration.accepts_completion(&snapshot));
        assert!(snapshot.observation_frame().is_err());
    }

    #[test]
    fn snapshot_framing_enforces_the_aggregate_limit_across_individually_valid_sources() {
        let mut snapshot = completed();
        let maximum = CollectionBudget::upper_limits().max_snapshot_rows;
        snapshot.sources[0].records = maximum;
        snapshot.records = maximum;
        snapshot.observation_frame().unwrap().validate().unwrap();
        snapshot.sources[1].records = 1;
        assert!(snapshot.observation_frame().is_err());
        snapshot.records += 1;
        assert!(snapshot.sources.iter().all(StateSourceCoverage::is_valid));
        assert!(snapshot.observation_frame().is_err());
    }
}
