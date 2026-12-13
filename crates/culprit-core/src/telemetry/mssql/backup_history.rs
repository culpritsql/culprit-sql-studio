//! Retained database-native backup metadata is not collector recovery, an event feed or a restore guarantee.
use super::{CollectionDescription, NativeReadContext, Result};
use culprit_mssql::facts::selected::SelectedRead;
use culprit_protocol::CollectionStop;

pub fn backup_history_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    let SelectedRead::BackupHistory(read) = source.selected_mssql_read()? else {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    };
    Ok(read.into_context())
}

#[cfg(test)]
pub(crate) mod tests;
