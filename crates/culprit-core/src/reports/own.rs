//! The reports that only one engine has, over Core's own rows. Each engine's list says which ones there are.
use crate::{
    SnapshotDraft,
    engines::remote_reads::RemoteReadStatistics,
    facts::EngineFact,
    telemetry::{
        ActivityObservation, CapturedOperationalRead, CapturedPoolSettingsRead, CollectionDescription, EngineInterval,
        NativeDataset, SnapshotDataset,
    },
};
use culprit_protocol::saved_report::{
    Archive, AttachOption, SavedHistoryReport, SavedQueryHistoryReport, SavedReport, SavedWindow, WithoutQueryGrant,
};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use ts_rs::TS;

#[cfg(test)]
export_bindings!(EngineReport, EngineReportKind,);

culprit_knowledge_roster::engine_reports! {
    /// One finished report, under the engine that made it.
    #[derive(Clone, Debug, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
    #[serde(tag = "engine", content = "report", rename_all = "lowercase", deny_unknown_fields)]
    pub enum EngineReport of EngineFact on NativeDataset,
    kept in SnapshotDraft as CapturedOperationalRead, settings as CapturedPoolSettingsRead,
    query_histories on CollectionDescription with RemoteReadStatistics,
    /// Which report it is. Whoever names one doesn't see whose it is.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
    #[serde(untagged)]
    kinds EngineReportKind
}

pub(crate) type Saved =
    SavedReport<EngineFact, EngineReportKind, NativeDataset, EngineReport, CollectionDescription, ActivityObservation>;

type History = SavedHistoryReport<EngineFact, EngineInterval, EngineReportKind, EngineReport>;

pub(crate) type QueryHistory = SavedQueryHistoryReport<
    CollectionDescription,
    RemoteReadStatistics,
    EngineReportKind,
    EngineReport,
    EngineFact,
    NativeDataset,
    ActivityObservation,
>;

static SAVED: LazyLock<Vec<Saved>> = LazyLock::new(EngineReport::saved);
static HISTORIES: LazyLock<Vec<History>> = LazyLock::new(EngineInterval::reports);
static QUERY_HISTORIES: LazyLock<Vec<QueryHistory>> = LazyLock::new(EngineReport::query_histories);

impl EngineReport {
    /// The declaration for a saved snapshot, including a settings read.
    pub fn snapshot_declaration(&self) -> Option<&'static Saved> {
        self.for_kind(EngineReportKind::saved)
    }

    /// The declaration for a whole history captured by the server.
    pub fn history_declaration(&self) -> Option<&'static History> {
        self.for_kind(EngineReportKind::history)
    }

    /// The declaration for a captured query history and its definitions.
    pub fn query_history_declaration(&self) -> Option<&'static QueryHistory> {
        self.for_kind(EngineReportKind::query_history)
    }
}

impl EngineReportKind {
    /// Every report that one saved capture can make.
    pub fn of_captures() -> impl Iterator<Item = Self> {
        SAVED
            .iter()
            .map(|saved| saved.kind)
            .chain(HISTORIES.iter().map(|history| history.kind))
            .chain(QUERY_HISTORIES.iter().map(|history| history.kind))
    }

    /// Those that the machine with the capture offers. The archive offers the ones with a name.
    pub(crate) fn of_local_captures() -> impl Iterator<Item = Self> {
        let snapshots = SAVED.iter().filter(|saved| saved.local.is_some()).map(|saved| saved.kind);
        snapshots
            .chain(HISTORIES.iter().map(|history| history.kind))
            .chain(QUERY_HISTORIES.iter().map(|history| history.kind))
    }

    /// The report about a whole history that a server keeps itself. `None` is a report about something else.
    pub fn history(self) -> Option<&'static History> {
        HISTORIES.iter().find(|history| history.kind == self)
    }

    /// The report about a saved query history and its statement definitions. `None` is a report about something else.
    pub fn query_history(self) -> Option<&'static QueryHistory> {
        QUERY_HISTORIES.iter().find(|history| history.kind == self)
    }

    /// How the archive offers it.
    pub fn archive(self) -> Archive {
        self.history()
            .map(|history| history.archive)
            .or_else(|| self.query_history().map(|history| history.archive))
            .or_else(|| self.saved().map(|saved| saved.archive))
            .unwrap_or(Archive::NoRoute)
    }

    /// What an agent without the grant for queries gets of it on the machine with the capture. `None` is no such report.
    pub fn without_query_grant(self) -> Option<WithoutQueryGrant> {
        let local = || self.saved()?.local.as_ref().map(|local| local.without_query_grant);
        self.history()
            .map(|history| history.without_query_grant)
            .or_else(|| self.query_history().map(|history| history.without_query_grant))
            .or_else(local)
    }

    /// Its CLI option for attaching a local capture to a scan, if scans can attach one.
    pub fn attach_option(self) -> Option<AttachOption> {
        self.saved()
            .and_then(|saved| saved.attach_option)
            .or_else(|| self.history().and_then(|history| history.attach_option))
    }

    /// Every engine report that declares a CLI option for attaching a local capture to a scan.
    pub fn attachment_options() -> impl Iterator<Item = (Self, AttachOption)> {
        SAVED
            .iter()
            .filter_map(|saved| Some((saved.kind, saved.attach_option?)))
            .chain(HISTORIES.iter().filter_map(|history| Some((history.kind, history.attach_option?))))
    }

    /// Whether a later scan keeps a capture of this snapshot dataset for this report.
    pub fn keeps_snapshot(self, dataset: SnapshotDataset) -> bool {
        self.keep(dataset).is_some() || (dataset == SnapshotDataset::Settings && self.keep_settings().is_some())
    }

    /// `None` is a report that only a scan makes, or one about a history.
    pub fn saved(self) -> Option<&'static Saved> {
        SAVED.iter().find(|saved| saved.kind == self)
    }

    /// The reports that a window over the archive shows of a capture, whether or not anybody can explain them.
    pub(crate) fn in_windows(
        source: &CollectionDescription,
    ) -> impl Iterator<Item = (Self, &'static SavedWindow<EngineReport>)> {
        let (engine, header) = (source.target.engine(), source.observation.snapshot());
        SAVED
            .iter()
            .filter(move |saved| saved.engine == engine && header.is_some_and(|header| saved.is_asked_in(header)))
            .filter_map(|saved| Some((saved.kind, saved.window.as_ref()?)))
    }

    pub(crate) fn datasets(self) -> &'static [SnapshotDataset] {
        self.saved().map_or(&[], |saved| &saved.datasets)
    }
}
