use crate::{open_transactions, read::NativeRead, sources, version_store};
use culprit_model::{Result, Source};
use culprit_mssql_knowledge::cleanup::capture::CleanupRow;

#[derive(Clone, Copy)]
pub(crate) enum CleanupFamily {
    Horizon,
    Tempdb,
    Persistent,
}
impl CleanupFamily {
    pub(crate) fn source(self) -> &'static Source {
        match self {
            Self::Horizon => &sources::OPEN_TRANSACTIONS,
            Self::Tempdb => &sources::VERSION_STORE,
            Self::Persistent => &sources::PERSISTENT_VERSION_STORE,
        }
    }
    pub(crate) async fn read(self, reader: &mut impl NativeRead) -> Result<Option<CleanupRow>> {
        match self {
            Self::Horizon => open_transactions::read(reader, open_transactions::Selection::AllOtherUserSessions)
                .await
                .map(|row| Some(CleanupRow::Horizon(row))),
            Self::Tempdb => version_store::read(reader).await.map(|row| Some(CleanupRow::Tempdb(row))),
            Self::Persistent => version_store::persistent::read(reader)
                .await
                .map(|row| row.map(|row| CleanupRow::Persistent(Box::new(row)))),
        }
    }
}
