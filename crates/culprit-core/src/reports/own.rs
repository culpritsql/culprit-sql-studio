//! The reports that only one engine has, over Core's own rows. Each engine's list says which ones there are.
use crate::{
    SnapshotDraft,
    facts::EngineFact,
    telemetry::{CapturedOperationalRead, NativeDataset, SnapshotDataset},
};
use culprit_protocol::saved_report::{SavedReport, SavedWindow};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use ts_rs::TS;

#[cfg(test)]
export_bindings!(EngineReport, EngineReportKind,);

culprit_knowledge_roster::engine_reports! {
    /// One finished report, under the engine that made it.
    #[derive(Clone, Debug, Serialize, Deserialize, TS, culprit_model::EngineOwners)]
    #[serde(tag = "engine", content = "report", rename_all = "lowercase")]
    pub enum EngineReport of EngineFact on NativeDataset, kept in SnapshotDraft as CapturedOperationalRead,
    /// Which report it is. Whoever names one doesn't see whose it is.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
    #[serde(untagged)]
    kinds EngineReportKind
}

type Saved = SavedReport<EngineFact, EngineReportKind, NativeDataset, EngineReport>;

static SAVED: LazyLock<Vec<Saved>> = LazyLock::new(EngineReport::saved);

impl EngineReportKind {
    /// Every report that one saved capture can make.
    pub fn of_captures() -> impl Iterator<Item = Self> {
        SAVED.iter().map(|saved| saved.kind)
    }

    /// Those that the machine with the capture offers. The archive offers the ones with a name.
    pub(crate) fn of_local_captures() -> impl Iterator<Item = Self> {
        SAVED.iter().filter(|saved| saved.local.is_some()).map(|saved| saved.kind)
    }

    /// `None` is a report that only a scan makes.
    pub fn saved(self) -> Option<&'static Saved> {
        SAVED.iter().find(|saved| saved.kind == self)
    }

    /// What a window over the archive shows of a capture of this dataset.
    pub(crate) fn in_windows(
        dataset: SnapshotDataset,
    ) -> impl Iterator<Item = (Self, &'static SavedWindow<EngineReport>)> {
        SAVED
            .iter()
            .filter(move |saved| saved.datasets.contains(&dataset))
            .filter_map(|saved| Some((saved.kind, saved.window.as_ref()?)))
    }

    pub(crate) fn datasets(self) -> &'static [SnapshotDataset] {
        self.saved().map_or(&[], |saved| &saved.datasets)
    }
}
