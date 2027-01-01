//! What an engine answers about itself, without a scan or a saved read.

use crate::engine_policy::EngineAnalysisPolicy;
use crate::evidence::requirements::EvidencePolicy;
use crate::maintenance::CleanupWords;
use crate::partition_tail::PartitionPolicy;
use crate::replication::{ChannelTrend, Details, LagAdvice, NativeSample, SampleConditions};
use crate::request_policy::RequestPolicy;
use crate::sections::{GenericDecl, JobsDecl};
use crate::sql_lint::SqlLintContribution;
use crate::wait_policy::WaitPolicy;
use crate::worker_queue::WorkerPressureWords;
use culprit_model::catalog::Setting;
use culprit_model::coverage::{StateSourceCoverage, sources};
use culprit_model::i18n::Message;
use culprit_model::identity::{NativeQueryIdentity, SharedResourceIdentity};
use culprit_model::native_counters::NativeCounterSet;
use culprit_model::replication::NativeReplicationSample;
use culprit_model::reports::dashboard::TileStatus;
use culprit_model::resources::ConnectionOutcomeProfile;
use culprit_model::workload::HistoryWording;
use culprit_model::{EngineId, MeasurementScope, Profile, message};
use culprit_protocol::ObservedSample;
use culprit_protocol::editor::EditorCatalogQueries;
use culprit_protocol::redact::SharingGap;
use culprit_protocol::scan_sources::ScanSources;
use culprit_protocol::settings::SettingObservation;
use culprit_protocol::wait_semantics::WaitRules;

/// An engine that Culprit has code for. Its Knowledge declares one, and the roster lists them all.
pub struct OwnEngine {
    pub analysis: &'static EngineAnalysisPolicy,
    pub policies: OwnPolicies,
}

impl OwnEngine {
    pub fn id(&self) -> &'static EngineId {
        self.analysis.id
    }
}

/// The answers of one engine. There is no default to start from, so a new question doesn't compile until every engine
/// has answered it. `None` is an answer as well: the engine has nothing of the kind.
#[derive(Clone, Copy)]
pub struct OwnPolicies {
    /// The sources that the shared checks can rest on.
    pub evidence: EvidencePolicy,
    /// The reads of a scan, and the saved captures that stand in for them.
    pub sources: &'static ScanSources,
    /// The statements that list tables and columns for the SQL editor.
    pub editor_catalog: Option<EditorCatalogQueries>,
    pub sql_lint: &'static SqlLintContribution,
    /// What the name of a wait means.
    pub wait_rules: &'static WaitRules,
    /// How the checks and the dashboard read those waits.
    pub waits: &'static WaitPolicy,
    pub history_wording: Option<HistoryWording>,
    /// How the catalog says where the last partition of a table ends.
    pub partitions: Option<PartitionPolicy>,
    pub jobs: Option<&'static JobsDecl>,
    /// The report sections that are only labels and values.
    pub generic_sections: fn() -> &'static [&'static GenericDecl],
    /// What a held cleanup is called here.
    pub cleanup: Option<CleanupWords>,
    pub worker_pressure: Option<WorkerPressureWords>,
    /// Which counters of this source count connections, and by which clock.
    pub connection_outcomes: Option<fn(&str, &NativeCounterSet) -> Option<ConnectionOutcomeProfile>>,
    pub counters: CounterPolicy,
    /// The code and name of an error of a statement or a replica. Only the owner of the code knows its name.
    pub statement_error: Option<fn(&Profile, &str) -> Option<String>>,
    /// The node that ran a statement, if the identity of the statement names it.
    pub statement_member: Option<fn(&NativeQueryIdentity) -> Option<SharedResourceIdentity>>,
    /// For an engine with troubles that only the files of its log show: which ones they are, and how to let Culprit read it.
    pub only_in_its_log: Option<fn() -> Message>,
    pub replication: Option<ReplicationPolicy>,
    pub settings: SettingPolicy,
    /// `None` if no poll shows the requests of its sessions.
    pub requests: Option<RequestPolicy>,
    /// How the shared tiles are filled. `None` if the engine fills them from facts of its own.
    pub dashboard: Option<DashboardPolicy>,
}

/// The counters that the engine's own reads sample.
#[derive(Clone, Copy)]
pub struct CounterPolicy {
    /// Whether one of its reads made this set of counters.
    pub owns: Option<fn(&NativeCounterSet, &str) -> bool>,
    /// What a set of its own has to fulfil beyond the shared rule.
    pub admits: Option<fn(&NativeCounterSet, &ObservedSample<'_>) -> bool>,
    pub sharing: CounterSharing,
}

/// What a shared copy of a scan shows of the counters.
#[derive(Clone, Copy)]
pub enum CounterSharing {
    /// The rule that all engines share. It hides the value of a property unless the engine's reads write one with this
    /// name beside a counter.
    Known(fn(&str) -> bool),
    /// A rule of the engine's own, for counters that it can judge better.
    Own(ShareCounters),
}

/// The counters as the copy may show them, or the sources that it goes without because a counter isn't valid.
pub type ShareCounters = fn(Vec<NativeCounterSet>) -> Result<Vec<NativeCounterSet>, Vec<SharingGap>>;

impl CounterSharing {
    pub fn share(self, counters: Vec<NativeCounterSet>) -> Result<Vec<NativeCounterSet>, Vec<SharingGap>> {
        match self {
            Self::Known(known) => culprit_model::redact::redact_resource_counters(counters, known).map_err(|_| {
                vec![SharingGap { source: sources::RESOURCES, reason: message!("collection.invalid_source") }]
            }),
            Self::Own(share) => share(counters),
        }
    }
}

/// What the engine's server says about its replicas and their links.
#[derive(Clone, Copy)]
pub struct ReplicationPolicy {
    /// Whether one of its reads gives this name to its rows. No two engines may claim the same name.
    pub owns_view: fn(&str) -> bool,
    /// Whether every row of those views is a fact of the engine itself, and never the shared form.
    pub own_facts_only: bool,
    /// Whether the coverage of a source fits a read with or without a topology. `None` if it reads no topology.
    pub topology: Option<fn(&StateSourceCoverage, bool) -> bool>,
    /// Whether its reads write this property about a sender, a slot or a channel. A shared copy hides the value of any
    /// other. `None` if it reads no replication through the connection to a database.
    pub known_property: Option<fn(&str) -> bool>,
    pub channel: Option<&'static ChannelTrend>,
    pub advice: LagAdvice,
    /// What these sources can't show.
    pub limitations: Option<SourceLimitations>,
    /// How to read a row in the shared form. `None` if it has no such rows.
    pub rows: Option<ReplicationRows>,
}

/// The sentences about what these sources can't show.
pub type SourceLimitations = fn(&[StateSourceCoverage]) -> Vec<String>;

#[derive(Clone, Copy)]
pub struct ReplicationRows {
    pub conditions: SampleConditions,
    pub describe: DescribeSample,
}

/// The details of a row. The sample stands beside them if it says which session the row is about.
pub type ReplicationDetails<'a> = (Details, Option<&'a NativeReplicationSample>);

pub type DescribeSample = for<'a> fn(&NativeSample<'_>, &'a NativeReplicationSample) -> Option<ReplicationDetails<'a>>;

#[derive(Clone, Copy)]
pub struct SettingPolicy {
    /// Reads a setting from a capture that doesn't say in which format it is. `None` if such a capture isn't enough.
    pub plain: Option<fn(&SettingObservation) -> Option<SavedSetting>>,
    /// Whether a finding about this subject rests on the setting.
    pub proves: fn(&SettingObservation, &str) -> bool,
}

/// What a saved row says about a setting.
#[derive(Clone, Debug, PartialEq)]
pub enum SavedSetting {
    Configured(Setting),
    /// A number that the server counts and shows among its settings. Nobody configured it.
    Measured,
}

/// A finding that is about one setting and named after it.
pub fn is_named_after(setting: &SettingObservation, subject: &str) -> bool {
    setting.name == subject
        && matches!(setting.scope, MeasurementScope::Server | MeasurementScope::Node | MeasurementScope::Database)
}

/// How the tiles about health and replication are filled from what every scan can have.
#[derive(Clone, Copy)]
pub struct DashboardPolicy {
    /// The source whose note explains why there is no health to show.
    pub pressure_source: Option<&'static str>,
    pub connection_source: Option<&'static str>,
    pub no_replication: NoReplication,
    /// What the settings say about statistics that the server no longer records.
    pub statistics_warning: Option<StatisticsWarning>,
}

/// What a person has to know about the statistics. `None` if the settings say nothing against them.
pub type StatisticsWarning = fn(&[Setting]) -> Option<Message>;

/// What the tile shows if the scan has no replica.
#[derive(Clone, Copy)]
pub struct NoReplication {
    pub status: TileStatus,
    pub words: &'static str,
}

impl DashboardPolicy {
    /// For an engine that says nothing about its replicas.
    pub const UNREADABLE: Self = Self {
        pressure_source: None,
        connection_source: None,
        no_replication: NoReplication {
            status: TileStatus::Unavailable,
            words: culprit_model::key!("view.dashboard.replication.unreadable"),
        },
        statistics_warning: None,
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setting_supports_its_own_name_at_a_database_node_or_server_scope() {
        use culprit_protocol::settings::{SettingDefaultSource, SettingNature};
        let mut setting = SettingObservation {
            source: "settings".into(),
            namespace: "options".into(),
            name: "max_workers".into(),
            scope: MeasurementScope::Server,
            nature: SettingNature::Configuration,
            value: Some("12".into()),
            value_in_use: None,
            value_for_secondary: None,
            unit: None,
            native_context: None,
            native_source: None,
            pending_restart: None,
            native_is_default: None,
            default_value: None,
            default_source: SettingDefaultSource::Unknown,
        };
        for scope in [MeasurementScope::Server, MeasurementScope::Node, MeasurementScope::Database] {
            setting.scope = scope;
            assert!(is_named_after(&setting, "max_workers"));
            assert!(!is_named_after(&setting, "max_connections"));
        }
        setting.scope = MeasurementScope::Session;
        assert!(!is_named_after(&setting, "max_workers"));
    }

    #[test]
    fn an_engine_with_a_rule_of_its_own_decides_what_a_shared_copy_shows_of_its_counters() {
        let refuse = |_| Err(vec![SharingGap { source: "own", reason: message!("collection.invalid_source") }]);
        assert_eq!(CounterSharing::Own(refuse).share(Vec::new()).unwrap_err()[0].source, "own");
        assert!(CounterSharing::Known(|_| false).share(Vec::new()).unwrap().is_empty());
    }
}
