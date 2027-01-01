use super::*;
use crate::facts::{MssqlFact, snapshot::SnapshotSample};
use culprit_model::{format, message, t};

/// One native backup roster with its original database, member and coverage.
pub struct BackupHistoryRead<'a> {
    context: NativeReadContext,
    scope: &'a MssqlBackupHistoryScope,
    coverage: &'a StateSourceCoverage,
}

impl<'a> BackupHistoryRead<'a> {
    pub(crate) fn from_original(
        context: NativeReadContext,
        scope: &'a MssqlBackupHistoryScope,
        coverage: &'a StateSourceCoverage,
    ) -> Result<Self> {
        if !scope.matches_context(&context) || !scope.accepts_coverage(coverage, coverage.records) {
            return invalid();
        }
        Ok(Self { context, scope, coverage })
    }

    pub fn into_context(self) -> NativeReadContext {
        self.context
    }

    /// Explain the rows of a capture. A row of another read refuses it.
    pub fn explain_rows<'row, Request: 'row, Source: 'row, Point: 'row, Row>(
        self,
        rows: impl IntoIterator<Item = &'row Row>,
        read_complete: bool,
    ) -> Result<BackupHistoryReport>
    where
        Row: SnapshotSample<NativeFact = MssqlFact<Request, Source, Point>> + 'row,
    {
        let points = rows.into_iter().map(|row| match row.native_fact() {
            Some(MssqlFact::MssqlBackupHistory(point)) if row.is_valid() => {
                Ok((row.sample_identity().key, point.as_ref()))
            }
            _ => Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error())),
        });
        self.explain(points, read_complete)
    }

    pub fn contains(&self, point: &MssqlBackupHistoryObservation) -> bool {
        self.coverage.state == SourceState::Partial
            && self.coverage.admits_row()
            && point.fits_original(&self.context, self.scope, self.coverage.records)
    }

    pub fn explain<'row>(
        self,
        observations: impl IntoIterator<Item = Result<(&'row str, &'row MssqlBackupHistoryObservation)>>,
        read_complete: bool,
    ) -> Result<BackupHistoryReport> {
        let mut points = Vec::new();
        let mut keys = BTreeSet::new();
        let mut positions = BTreeSet::new();
        for observation in observations {
            let (key, point) = observation?;
            if points.len() >= self.coverage.records as usize
                || !self.contains(point)
                || !keys.insert(key)
                || point.key()? != key
                || !positions.insert(point.position)
            {
                return invalid();
            }
            points.push((key, point));
        }
        let Self { context, scope, coverage } = self;
        if read_complete && points.len() != coverage.records as usize
            || !backup_history_roster_is_unique(points.iter().map(|(_, point)| &point.record))
        {
            return invalid();
        }
        points.sort_by_key(|(_, point)| point.position);
        let source_state =
            if coverage.state == SourceState::Unavailable { SourceState::Unavailable } else { SourceState::Partial };
        let summary = if source_state == SourceState::Unavailable {
            t!("view.backup_history.summary.unavailable")
        } else if points.is_empty() {
            t!("view.backup_history.summary.empty")
        } else {
            t!("view.backup_history.summary.recorded", count = format::digits(points.len().to_string()))
        };
        let limitations = limitations(scope, coverage, read_complete);
        let entries = points.into_iter().map(|(key, point)| entry(key, point)).collect();
        Ok(BackupHistoryReport {
            context,
            scope: scope.clone(),
            source: coverage.clone(),
            source_state,
            read_complete,
            title: message!("view.backup_history.title").into(),
            summary,
            limitations,
            entries,
        })
    }
}

fn limitations(scope: &MssqlBackupHistoryScope, coverage: &StateSourceCoverage, read_complete: bool) -> Vec<String> {
    let mut words = vec![
        t!("view.backup_history.limit.retained"),
        t!("view.backup_history.limit.clocks"),
        t!("view.backup_history.limit.recoverability"),
    ];
    match scope.profile {
        MssqlBackupHistoryProfile::AzureSqlDatabase => words.push(match scope.hyperscale {
            Some(true) => t!("view.backup_history.limit.hyperscale"),
            None => t!("view.backup_history.limit.deployment"),
            Some(false) => t!("view.backup_history.limit.azure_retention"),
        }),
        MssqlBackupHistoryProfile::SqlServerMsdb | MssqlBackupHistoryProfile::ManagedInstanceMsdb => {
            words.extend([
                t!("view.backup_history.limit.msdb"),
                t!("view.backup_history.limit.time_zone"),
                t!("view.backup_history.limit.initiator"),
            ]);
            if scope.profile == MssqlBackupHistoryProfile::ManagedInstanceMsdb {
                words.push(t!("view.backup_history.limit.mi"));
            }
        }
    }
    if !read_complete || coverage.stopped == Some(CollectionStop::RowLimit) {
        words.push(t!("view.backup_history.limit.partial"));
    }
    if let Some(cut) = coverage.first_rows_message() {
        words.push(cut.render());
    } else if let Some(stopped) = coverage.stopped {
        words.push(stopped.error().message);
    }
    if coverage.error_code == Some(ErrorCode::PermissionDenied) {
        words.push(t!("view.backup_history.limit.permission"));
    }
    words
}
fn entry(key: &str, point: &MssqlBackupHistoryObservation) -> BackupHistoryEntry {
    let title = match point.record.backup_type() {
        Some(MssqlBackupType::Database) => t!("view.backup_history.entry.database"),
        Some(MssqlBackupType::DifferentialDatabase) => t!("view.backup_history.entry.differential"),
        Some(MssqlBackupType::Log) => t!("view.backup_history.entry.log"),
        Some(MssqlBackupType::File | MssqlBackupType::DifferentialFile) => t!("view.backup_history.entry.file"),
        Some(MssqlBackupType::Partial | MssqlBackupType::DifferentialPartial) => {
            t!("view.backup_history.entry.partial")
        }
        None => t!("view.backup_history.entry.unknown"),
    };
    let explanation = if matches!(&point.record,MssqlBackupRecord::Msdb(backup) if backup.flags.damaged==Some(true)) {
        t!("view.backup_history.entry.damaged")
    } else {
        t!("view.backup_history.entry.recorded")
    };
    BackupHistoryEntry {
        observation_key: key.to_owned(),
        observed_at: point.observed_at.clone(),
        native: point.record.clone(),
        title,
        explanation,
        investigation: t!("view.backup_history.investigate"),
        verify: t!("view.backup_history.verify"),
    }
}

#[cfg(test)]
mod tests;
