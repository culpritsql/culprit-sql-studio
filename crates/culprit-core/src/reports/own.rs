//! The reports that only one engine has, over Core's own rows. Each engine's list says which ones there are.
use crate::{
    SnapshotDraft,
    facts::EngineFact,
    telemetry::{CapturedOperationalRead, CollectionDescription, EngineInterval, NativeDataset, SnapshotDataset},
};
use culprit_protocol::saved_report::{Archive, SavedHistoryReport, SavedReport, SavedWindow, WithoutQueryGrant};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use ts_rs::TS;

#[cfg(test)]
export_bindings!(EngineReport, EngineReportKind,);

culprit_knowledge_roster::engine_reports! {
    /// One finished report, under the engine that made it.
    #[derive(Clone, Debug, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
    #[serde(tag = "engine", content = "report", rename_all = "lowercase", deny_unknown_fields)]
    pub enum EngineReport of EngineFact on NativeDataset, kept in SnapshotDraft as CapturedOperationalRead,
    /// Which report it is. Whoever names one doesn't see whose it is.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
    #[serde(untagged)]
    kinds EngineReportKind
}

type Saved = SavedReport<EngineFact, EngineReportKind, NativeDataset, EngineReport>;

type History = SavedHistoryReport<EngineFact, EngineInterval, EngineReportKind, EngineReport>;

static SAVED: LazyLock<Vec<Saved>> = LazyLock::new(EngineReport::saved);
static HISTORIES: LazyLock<Vec<History>> = LazyLock::new(EngineInterval::reports);

impl EngineReportKind {
    /// Every report that one saved capture can make.
    pub fn of_captures() -> impl Iterator<Item = Self> {
        SAVED.iter().map(|saved| saved.kind).chain(HISTORIES.iter().map(|history| history.kind))
    }

    /// Those that the machine with the capture offers. The archive offers the ones with a name.
    pub(crate) fn of_local_captures() -> impl Iterator<Item = Self> {
        let snapshots = SAVED.iter().filter(|saved| saved.local.is_some()).map(|saved| saved.kind);
        snapshots.chain(HISTORIES.iter().map(|history| history.kind))
    }

    /// The report about a whole history that a server keeps itself. `None` is a report about something else.
    pub fn history(self) -> Option<&'static History> {
        HISTORIES.iter().find(|history| history.kind == self)
    }

    /// How the archive offers it.
    pub fn archive(self) -> Archive {
        let history = self.history().map(|history| history.archive);
        history.or_else(|| self.saved().map(|saved| saved.archive)).unwrap_or(Archive::NoRoute)
    }

    /// What an agent without the grant for queries gets of it on the machine with the capture. `None` is no such report.
    pub fn without_query_grant(self) -> Option<WithoutQueryGrant> {
        let local = || self.saved()?.local.as_ref().map(|local| local.without_query_grant);
        self.history().map(|history| history.without_query_grant).or_else(local)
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
