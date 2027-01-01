//! Stable identity of an observed diagnostic population, including its exact source authority.
use crate::{
    ActivityPopulation, CollectionTarget, DiagnosticScopeKey, SourcePartition, TelemetryRange, capture_digest,
    invalid_page, valid_key,
};
use culprit_model::{
    MeasurementScope, Result,
    coverage::{HiddenStart, UnplacedAnswer},
    derived_diagnosis::CollectedQueryPopulation,
    time::ObservationBounds,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A history cannot be relabeled as current work, or an arbitrary window as an engine-owned interval.
pub enum DiagnosticPeriod {
    Current,
    NativeInterval,
    TimeWindow,
}
pub trait DiagnosticSource: Serialize + PartialEq {
    fn period(&self) -> DiagnosticPeriod;
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum DiagnosticPopulation<Source> {
    Activity {
        population: ActivityPopulation,
    },
    Source {
        source: Source,
        range: TelemetryRange,
    },
    /// Every hour of one query history. Unlike an interval of it, it can have an incident that lasts for hours.
    QueryHistory {
        history: CollectedQueryPopulation,
    },
    /// Every hour of the counters that a server keeps itself. Each capture names the run of the server that it read, and
    /// an incident of these hours outlives that run.
    CountedHistory {
        history: CollectedQueryPopulation,
    },
}

impl<Source: DiagnosticSource> DiagnosticPopulation<Source> {
    pub fn is_valid(&self) -> bool {
        let (source, range) = match self {
            Self::Activity { .. } => return true,
            Self::QueryHistory { history } | Self::CountedHistory { history } => return history.is_known(),
            Self::Source { source, range } => (source, range),
        };
        match (source.period(), range) {
            (DiagnosticPeriod::Current, TelemetryRange::Current) => true,
            (DiagnosticPeriod::NativeInterval, TelemetryRange::NativeInterval { interval }) => {
                valid_key(&interval.native_id) && ObservationBounds::new(&interval.from, &interval.until).is_some()
            }
            (DiagnosticPeriod::TimeWindow, TelemetryRange::TimeWindow { from, until }) => {
                ObservationBounds::new(from, until).is_some()
            }
            _ => false,
        }
    }
}

impl<Source> DiagnosticPopulation<Source> {
    /// Whether a read saw it as it was at that moment. Everything else is a history that the server keeps.
    pub fn is_of_one_moment(&self) -> bool {
        matches!(self, Self::Activity { .. } | Self::Source { range: TelemetryRange::Current, .. })
    }

    /// Whose hours these are. `None` if the incident isn't about the hours of a history.
    pub fn history(&self) -> Option<&CollectedQueryPopulation> {
        match self {
            Self::QueryHistory { history } | Self::CountedHistory { history } => Some(history),
            Self::Activity { .. } | Self::Source { .. } => None,
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct DiagnosticScope<Source> {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub source: String,
    pub population: DiagnosticPopulation<Source>,
    pub measurement_scope: culprit_model::MeasurementScope,
    /// A verified native generation, never a collector epoch or a fabricated uptime identity.
    pub native_epoch: Option<String>,
    /// The copy of the database that was read is the only one that takes writes, as its engine says. It can change while
    /// the process stays the same, so it says nothing about who that is.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub only_writer: bool,
    /// The server hides when it was started, and its engine says that its sessions can be followed all the same. As with
    /// `only_writer`, it says nothing about who that is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub hidden_start: Option<Box<HiddenStart>>,
}
/// What the poll that opened an incident found out besides who its scope is. It isn't in the key, and two incidents of one
/// scope can differ in it. One opened before a failover and the other one after it, for example.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SeenAtOpening {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    only_writer: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hidden_start: Option<Box<HiddenStart>>,
}

impl SeenAtOpening {
    pub fn is_nothing(&self) -> bool {
        *self == Self::default()
    }
}

impl<Source> DiagnosticScope<Source> {
    /// Who this is. A new field has to be decided here: what only one poll found out isn't part of it.
    fn who(
        &self,
    ) -> (&CollectionTarget, &SourcePartition, &str, &DiagnosticPopulation<Source>, MeasurementScope, &Option<String>)
    {
        let Self {
            target,
            partition,
            source,
            population,
            measurement_scope,
            native_epoch,
            only_writer: _,
            hidden_start: _,
        } = self;
        (target, partition, source, population, *measurement_scope, native_epoch)
    }

    /// Who this is, and what else its poll found out.
    pub fn apart(&self) -> (Self, SeenAtOpening)
    where
        Source: Clone,
    {
        let seen = SeenAtOpening { only_writer: self.only_writer, hidden_start: self.hidden_start.clone() };
        (self.with_seen(SeenAtOpening::default()), seen)
    }

    /// The scope of the incident whose poll found this out.
    pub fn with_seen(&self, seen: SeenAtOpening) -> Self
    where
        Source: Clone,
    {
        let SeenAtOpening { only_writer, hidden_start } = seen;
        Self { only_writer, hidden_start, ..self.clone() }
    }
}
impl<Source> DiagnosticScope<Source> {
    /// Whether a session that this scope names is the same one in the next poll of it.
    pub fn follows_sessions(&self) -> bool {
        self.partition.names_a_run(self.native_epoch.as_deref(), self.hidden_start.as_deref())
    }

    /// Whether one incident can name captures with these two scope IDs. As with one ID, this alone proves nothing about a
    /// scope that outlives a run.
    pub(crate) fn spans_receipts(&self, first: &str, other: &str) -> bool {
        first == other || self.outlives_a_run()
    }

    fn outlives_a_run(&self) -> bool {
        matches!(self.population, DiagnosticPopulation::CountedHistory { .. })
    }

    /// The question retains its resource and generation even when its route changes.
    pub fn matches_participant<Row>(&self, focus: &crate::activity::ActivityRequestFocus<Row>) -> bool {
        self.source == focus.source
            && self.native_epoch == focus.epoch
            && self.partition == focus.partition
            && self.target.same_resource(&focus.target)
    }

    /// The same resource and member, whichever run of the server the question comes from.
    pub(crate) fn matches_participant_of_any_run<Row>(
        &self,
        focus: &crate::activity::ActivityRequestFocus<Row>,
    ) -> bool {
        self.source == focus.source
            && self.partition.same_member(&focus.partition)
            && self.target.same_resource(&focus.target)
    }

    /// The same scope in the run of the server that this request was seen in. Whether it's the same server is for the
    /// caller to check. `answer` is what the server said if it hid its start from this request's poll.
    pub fn in_the_run_of<Row>(
        &self,
        focus: &crate::activity::ActivityRequestFocus<Row>,
        answer: Option<&UnplacedAnswer>,
    ) -> Self
    where
        Source: Clone,
    {
        self.in_run(focus.partition.clone(), focus.epoch.clone(), answer)
    }

    pub(crate) fn in_run(
        &self,
        partition: SourcePartition,
        native_epoch: Option<String>,
        answer: Option<&UnplacedAnswer>,
    ) -> Self
    where
        Source: Clone,
    {
        let answer = answer.filter(|_| native_epoch.is_none());
        let hidden_start = answer.map(|answer| Box::new(HiddenStart { answer: answer.clone(), ran_since: None }));
        Self { partition, native_epoch, hidden_start, ..self.clone() }
    }
}
impl<Source: DiagnosticSource> DiagnosticScope<Source> {
    pub fn is_valid(&self) -> bool {
        // A configured connection identifies an attempt. Only an observed resource can own an episode.
        !matches!(self.target, CollectionTarget::ConfiguredConnection(_))
            && self.partition.is_valid_for(&self.target)
            && self.population.is_valid()
            && valid_key(&self.source)
            && self.native_epoch.as_deref().is_none_or(valid_key)
            && match &self.partition {
                SourcePartition::Target => true,
                SourcePartition::InstanceLocal { epoch, .. } => epoch == &self.native_epoch,
            }
            && self.hidden_start.as_ref().is_none_or(|start| {
                start.is_valid() && self.native_epoch.is_none() && self.partition.member().is_some()
            })
    }
    /// Unknown actor visibility is never recovery. The source must have read this generation
    /// to the end, or have counted whom it left out.
    pub fn can_resolve_activity(&self, read: &crate::ActivitySnapshotDescription) -> bool {
        matches!(self.population, DiagnosticPopulation::Activity { .. })
            && self.source == read.coverage.source
            && self.is_valid()
            && self.follows_sessions()
            && read.can_show_absence()
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        let native =
            (self.target.telemetry_id()?, &self.source, &self.native_epoch, &self.population, self.measurement_scope);
        match &self.partition {
            SourcePartition::Target => capture_digest(&native),
            partition => capture_digest(&(partition, native)),
        }
    }
    /// What a capture and its rows call this scope. A database with an ID of its own keeps its `key` under another name or
    /// address, and a capture can hold an incident from before that change and one from after it.
    pub fn binding_key(&self) -> Result<String> {
        self.key()?;
        capture_digest(&self.who())
    }

    /// Whether an incident with this scope can name a capture with this scope ID. Where the scope outlives a run of the
    /// server, any ID can be right, and only the description of the capture says whether it is. That's why nobody outside
    /// of the protocol can ask this.
    pub(crate) fn accepts_receipt(&self, id: &str) -> bool {
        self.is_valid() && (self.outlives_a_run() || self.receipt_scope_id().is_ok_and(|own| own == id))
    }

    /// Recreate the plain capture namespace from the original question. Focused results are independent inputs. The
    /// captures of counters have no namespace in common.
    pub fn receipt_scope_id(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        match self.population {
            DiagnosticPopulation::Activity { population } => self.partition.scoped_id(
                crate::CAPTURE_SCOPE_DOMAIN,
                &self.target,
                &self.source,
                &population.receipt_identity(&self.native_epoch, self.measurement_scope, &()),
            ),
            DiagnosticPopulation::Source { .. } | DiagnosticPopulation::QueryHistory { .. } => {
                self.partition.scoped_id(crate::CAPTURE_SCOPE_DOMAIN, &self.target, &self.source, &())
            }
            DiagnosticPopulation::CountedHistory { .. } => Err(culprit_model::locate_error!(invalid_page())),
        }
    }

    pub fn same_member(&self, other: &Self) -> bool {
        self.is_valid()
            && other.is_valid()
            && self.target.same_resource(&other.target)
            && self.source == other.source
            && self.partition.same_member(&other.partition)
    }
    /// Whether both name the same server, and not the same run of it as far as they say. One source can name a run in
    /// another way than the next one, so only the start of the server shows that there was a restart in between.
    pub(crate) fn can_be_another_run(&self, other: &Self) -> bool {
        self.is_valid()
            && other.is_valid()
            && self.target.same_resource(&other.target)
            && self.partition.member().is_some()
            && self.partition.same_member(&other.partition)
            && self.partition != other.partition
    }
    /// Whether this copy of the database takes the writes that the other one took. The connections to that one ended when it
    /// stopped, as the engine that calls a copy the only writer has to know. A copy that is only read says nothing about it.
    pub(crate) fn takes_over_from(&self, other: &Self) -> bool {
        self.is_valid()
            && other.is_valid()
            && self.only_writer
            && other.only_writer
            && self.target.same_resource(&other.target)
            && self.partition.member().is_some()
            && other.partition.member().is_some()
            && !self.partition.same_member(&other.partition)
    }
    /// The same history of the same database, which was restored or made anew since the other one. What belongs to the
    /// other one can't go on here. Without an ID on both sides, nobody knows that.
    pub fn replaces(&self, other: &Self) -> bool {
        self.population.history().is_some()
            && self.native_epoch.is_some()
            && other.native_epoch.is_some()
            && self.native_epoch != other.native_epoch
            && self.same_but_for_epoch(other)
    }

    /// Compare the typed inputs to the persisted key. Neither invalid owners nor missing source
    /// names can establish identity, even when the malformed values are identical.
    pub fn same_scope(&self, other: &Self) -> bool {
        self.native_epoch == other.native_epoch && self.same_but_for_epoch(other)
    }

    /// The key of what the server itself wrote down. That outlives a restart, so the run of the server isn't part of it.
    /// Without the name of the member nobody knows whether the next run is the same server.
    pub(crate) fn records_key(&self) -> Result<String> {
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &self.partition else { return self.key() };
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        let place = (self.target.telemetry_id()?, member, &self.source);
        capture_digest(&("diagnostic-records-v1", place, &self.population, self.measurement_scope))
    }

    /// Whether both read the same records, even if the server was started again in between.
    pub(crate) fn same_records(&self, other: &Self) -> bool {
        self.same_scope(other)
            || self.population == other.population
                && self.measurement_scope == other.measurement_scope
                && self.same_member(other)
    }

    /// Another history of the same database, for example the one of another server that counts only its own work. The IDs of
    /// their queries mean the same.
    pub fn is_beside(&self, other: &Self) -> bool {
        self.population.history().is_some()
            && other.population.history().is_some()
            && self.population != other.population
            && self.native_epoch == other.native_epoch
            && self.same_read(other)
    }

    fn same_but_for_epoch(&self, other: &Self) -> bool {
        self.population == other.population && self.same_read(other)
    }

    fn same_read(&self, other: &Self) -> bool {
        self.source == other.source
            && self.partition == other.partition
            && self.measurement_scope == other.measurement_scope
            && self.is_valid()
            && other.is_valid()
            && self.target.same_resource(&other.target)
    }
}
impl<Source: DiagnosticSource> DiagnosticScopeKey for DiagnosticScope<Source> {
    fn scope_key(&self) -> Result<String> {
        self.binding_key()
    }
    fn names_the_same(&self, other: &Self) -> bool {
        self.who() == other.who()
    }
}

#[cfg(test)]
mod tests {
    use super::{DiagnosticPeriod, DiagnosticPopulation, DiagnosticScope, DiagnosticSource};
    use crate::{DiagnosticScopeKey, SourcePartition, TelemetryRange};
    use culprit_model::{
        DatabaseIdentity, EngineId, MeasurementScope, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
        TelemetryInterval, UnplacedAnswer, UtcInstant, coverage::HiddenStart,
        derived_diagnosis::CollectedQueryPopulation,
    };
    use serde::Serialize;

    #[derive(Serialize, PartialEq, Clone, Debug)]
    enum Kind {
        Current,
        History,
        Events,
    }
    impl DiagnosticSource for Kind {
        fn period(&self) -> DiagnosticPeriod {
            match self {
                Self::Current => DiagnosticPeriod::Current,
                Self::History => DiagnosticPeriod::NativeInterval,
                Self::Events => DiagnosticPeriod::TimeWindow,
            }
        }
    }

    #[test]
    fn history_and_event_populations_require_their_original_time_basis() {
        let from = "2026-03-01T10:00:00Z";
        let until = "2026-03-01T11:00:00Z";
        let cases = [
            (Kind::Current, TelemetryRange::Current),
            (
                Kind::History,
                TelemetryRange::NativeInterval {
                    interval: TelemetryInterval { native_id: "1".into(), from: from.into(), until: until.into() },
                },
            ),
            (Kind::Events, TelemetryRange::TimeWindow { from: from.into(), until: until.into() }),
        ];
        for (source, expected) in &cases {
            for (_, range) in &cases {
                let population = DiagnosticPopulation::Source { source: source.clone(), range: range.clone() };
                assert_eq!(population.is_valid(), expected == range, "{population:?}");
            }
        }
    }

    #[test]
    fn an_incident_needs_to_know_which_history_its_hours_are_from() {
        let identity = |id: &str| NativeIdentity::new(id);
        let is_valid = |history| DiagnosticPopulation::<Kind>::QueryHistory { history }.is_valid();
        assert!(is_valid(CollectedQueryPopulation::Unpartitioned));
        assert!(is_valid(CollectedQueryPopulation::Population { identity: identity("primary") }));
        assert!(!is_valid(CollectedQueryPopulation::Population { identity: identity("") }));
        assert!(!is_valid(CollectedQueryPopulation::Unknown));
    }

    #[test]
    fn what_a_poll_found_out_is_told_apart_from_who_the_scope_is() {
        let hidden = |minute: u32| HiddenStart {
            answer: UnplacedAnswer::new("start", None).needs("a role"),
            ran_since: UtcInstant::parse(&format!("2026-03-01T10:{minute:02}:00Z")).ok(),
        };
        // Only a named server can hide its start.
        let member = SharedResourceIdentity {
            engine: EngineId::from_static("fixture-first"),
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("server"),
            native: NativeIdentity::new("first"),
        };
        let partition = SourcePartition::InstanceLocal { member: Some(member), epoch: None };
        let plain = DiagnosticScope { partition, native_epoch: None, ..database_scope() };
        let writer = DiagnosticScope { only_writer: true, ..plain.clone() };
        let first = DiagnosticScope { hidden_start: Some(Box::new(hidden(1))), ..plain.clone() };
        let second = DiagnosticScope { hidden_start: Some(Box::new(hidden(2))), ..writer.clone() };
        for scope in [&plain, &writer, &first, &second] {
            assert!(plain.names_the_same(scope));
            assert_eq!(plain.key().unwrap(), scope.key().unwrap());
            let (who, seen) = scope.apart();
            assert_eq!(who, plain);
            assert_eq!(who.with_seen(seen), *scope);
        }
        assert!(plain.apart().1.is_nothing());
        for other in [
            DiagnosticScope { partition: SourcePartition::Target, ..plain.clone() },
            DiagnosticScope { source: "another".into(), ..plain.clone() },
        ] {
            assert!(!plain.names_the_same(&other));
            assert_ne!(plain.key().unwrap(), other.key().unwrap());
        }
    }

    /// The receipts of an hour are the same, whatever they're used for.
    #[test]
    fn the_hours_of_a_history_share_a_scope_but_two_histories_do_not() {
        let history = |id: &str| {
            let identity = NativeIdentity::new(id);
            let history = CollectedQueryPopulation::Population { identity };
            DiagnosticScope { population: DiagnosticPopulation::QueryHistory { history }, ..database_scope() }
        };
        assert!(history("primary").same_scope(&history("primary")));
        assert!(!history("primary").same_scope(&history("replica")));
        assert!(history("primary").is_beside(&history("replica")));
        assert!(!history("primary").is_beside(&history("primary")));
        let restored = DiagnosticScope { native_epoch: Some("second".into()), ..history("replica") };
        assert!(!history("primary").is_beside(&restored), "its queries can have other IDs");
        assert!(!history("primary").is_beside(&database_scope()), "that one isn't a history");
        assert_eq!(history("primary").receipt_scope_id().unwrap(), database_scope().receipt_scope_id().unwrap());
    }

    #[test]
    fn only_the_hours_of_counters_outlive_the_run_that_a_capture_names() {
        let history = CollectedQueryPopulation::Population { identity: NativeIdentity::new("primary") };
        let of = |population| DiagnosticScope { population, ..database_scope() };
        let recorded = of(DiagnosticPopulation::QueryHistory { history: history.clone() });
        let own = recorded.receipt_scope_id().unwrap();
        assert!(recorded.accepts_receipt(&own) && recorded.spans_receipts(&own, &own));
        assert!(!recorded.accepts_receipt("another run") && !recorded.spans_receipts(&own, "another run"));

        let counted = of(DiagnosticPopulation::CountedHistory { history: history.clone() });
        assert!(counted.receipt_scope_id().is_err(), "each run has its own");
        assert!(counted.accepts_receipt(&own) && counted.accepts_receipt("another run"));
        assert!(counted.spans_receipts(&own, "another run"));
        assert_eq!((counted.population.history(), recorded.population.history()), (Some(&history), Some(&history)));
        let unknown = of(DiagnosticPopulation::CountedHistory { history: CollectedQueryPopulation::Unknown });
        assert!(!unknown.accepts_receipt(&own));
    }

    #[test]
    fn only_another_id_of_the_same_database_replaces_its_history() {
        let history = |epoch: Option<&str>| DiagnosticScope {
            population: DiagnosticPopulation::QueryHistory { history: CollectedQueryPopulation::Unpartitioned },
            native_epoch: epoch.map(str::to_owned),
            ..database_scope()
        };
        let restored = history(Some("second"));
        assert!(restored.replaces(&history(Some("first"))));
        assert!(!restored.replaces(&restored));
        assert!(!restored.replaces(&history(None)) && !history(None).replaces(&restored), "nobody knows");
        let other = DiagnosticScope { source: "waits".into(), ..history(Some("first")) };
        assert!(!restored.replaces(&other));
        // For anything else, another epoch is a restart of the server.
        let live = DiagnosticScope { native_epoch: Some("second".into()), ..database_scope() };
        assert!(!live.replaces(&database_scope()));
    }

    fn database_scope() -> DiagnosticScope<Kind> {
        DiagnosticScope {
            target: DatabaseIdentity::server(
                EngineId::from_static("fixture-first"),
                "orders",
                "db.example.test",
                1000,
                None,
            )
            .into(),
            partition: SourcePartition::Target,
            source: "work".into(),
            population: DiagnosticPopulation::Source { source: Kind::Current, range: TelemetryRange::Current },
            measurement_scope: MeasurementScope::Database,
            native_epoch: Some("first".into()),
            only_writer: false,
            hidden_start: None,
        }
    }

    #[test]
    fn a_configured_connection_cannot_impersonate_a_database_episode_by_copying_its_resource_id() {
        let database = database_scope();
        let mut route = database.clone();
        let identity = database.target.telemetry_id().unwrap();
        route.target =
            crate::CollectionTarget::ConfiguredConnection(culprit_model::identity::ConfiguredConnectionIdentity {
                id: culprit_model::Digest::parse(&identity).unwrap(),
                route_revision: culprit_model::Digest::sha256(b"revision"),
                name: "primary".into(),
                engine: database.target.engine(),
            });
        assert_eq!(route.target.telemetry_id().unwrap(), identity);
        assert!(database.is_valid() && route.target.is_valid());
        assert!(!database.target.same_resource(&route.target));
        assert!(!database.same_scope(&route));
        assert!(route.key().is_err() && route.receipt_scope_id().is_err());
    }

    #[test]
    fn typed_scope_comparison_preserves_server_incarnations_but_never_collapses_file_paths() {
        let mut first = database_scope();
        let mut identity = first.target.database().unwrap().clone();
        identity.incarnation = Some("native-one".into());
        first.target = identity.clone().into();
        identity.database = "renamed".into();
        let mut next = first.clone();
        next.target = identity.clone().into();
        assert_eq!(first.key().unwrap(), next.key().unwrap());
        assert!(first.same_scope(&next));
        identity.engine = EngineId::from_static("fixture-second");
        next.target = identity.into();
        assert!(!first.same_scope(&next));

        let file = |path: &str| {
            let mut identity = DatabaseIdentity::file(EngineId::from_static("fixture-file"), "orders", path.into());
            identity.incarnation = Some("native-one".into());
            crate::CollectionTarget::Database(identity)
        };
        first.target = file("first.db");
        next.target = file("second.db");
        assert_ne!(first.key().unwrap(), next.key().unwrap());
        assert!(!first.same_scope(&next));
    }

    #[test]
    fn a_restart_preserves_the_member_but_neither_the_old_scope_nor_two_missing_keys() {
        let first = database_scope();
        let mut next = first.clone();
        assert!(first.same_scope(&next));
        next.native_epoch = Some("second".into());
        assert!(first.same_member(&next));
        assert!(!first.same_scope(&next));
        next.source.clear();
        assert!(next.key().is_err());
        assert!(!next.same_scope(&next));
    }
}
