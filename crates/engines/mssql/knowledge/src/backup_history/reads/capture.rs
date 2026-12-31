//! Bound the native backup history and prove the same source still owns the captured frame.
use super::{Authority, Metadata};
#[cfg(any(test, feature = "native-test-support"))]
use crate::reads::Answers;
use crate::{
    activity::reads::IdentityDetail,
    backup_history::{
        BackupHistoryCoverage, BackupHistoryFrame, BackupRow, BackupWitness, MAX_ROWS, MssqlBackupHistoryObservation,
        MssqlBackupHistoryProfile, SOURCE, history_sql, metadata_sql,
    },
    capture_recipes::{CaptureLimit, Reader, Selects},
    dataset::{DatabaseAnalysis, MssqlDataset, PlainSubject, SAMPLES, Unscoped, UnscopedRead},
    local_source::{self, Detail},
    platform::CATALOG_EDITIONS,
    reads::{
        Captures, CapturesOf, Cost, DeclaredRecipe, FillsDataset, OnStandby, OwnRead, ReadId, ReadRow, Recipe, Repeats,
        Shared, Texts, WithoutRights,
    },
    rights,
    row::invalid_data,
    safety::{Admission, DeclaredSql, Owner, snapshot::under_load},
    session::{FrozenRequest, Opening, ReadError, SqlServerSession, source_failure, stops_remaining_reads},
};
use culprit_model::{
    MeasurementScope, ObservationBounds, Result, StateSourceCoverage,
    coverage::{SourcePart, WhyPartial},
};
use culprit_protocol::{
    CollectionBudget, CollectionStop, DatasetFields, NativeReadContext, RecipePurpose, recipes::RecipeSubject,
    saved_scan::ScanUse,
};

// Boxed/MI: first observed-platform1 +shared authority3, metadata before/after/final3,
// admission1 +history1 +final shared authority3. Azure uses its existing logical/physical owner instead.
const MAX_READER_QUERIES: u32 = 12;
const MAX_PAGE_BYTES: u32 = 256 * 1024;
const MAX_FRAME_BYTES: u32 = 512 * 1024;
pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    CollectionBudget {
        max_snapshot_rows: requested.max_snapshot_rows.min(MAX_ROWS),
        page_rows: requested.page_rows.min(16),
        page_bytes: requested.page_bytes.min(MAX_PAGE_BYTES),
        total_bytes: requested.total_bytes.min(MAX_FRAME_BYTES),
        max_pages: requested.max_pages.min(MAX_ROWS),
        max_queries: requested.max_queries.min(MAX_READER_QUERIES),
        statement_timeout_ms: requested.statement_timeout_ms.min(1_000),
        total_timeout_ms: requested.total_timeout_ms.min(5_000),
        ..requested.clone()
    }
}

pub struct Capture {
    host: String,
    port: u16,
    limit: u32,
    original: Option<(Authority, BackupWitness)>,
}
impl Capture {
    async fn read(
        io: &mut impl SqlServerSession,
        authority: &Authority,
        metadata: &Metadata,
        witness: &BackupWitness,
        limit: u32,
    ) -> Result<Vec<BackupRow>> {
        witness.require_layout()?;
        let admission = if authority.profile() == MssqlBackupHistoryProfile::AzureSqlDatabase {
            crate::resources::reads::admission::admit_resources(io).await
        } else {
            crate::resources::reads::instance_admission::admit_instance_resources(io).await
        };
        admission.map_err(ReadError::into_error)?;
        super::read(io, authority, metadata, limit).await
    }
}

/// The recorded backups of the selected database.
#[derive(Clone, Copy)]
pub struct BackupHistory;

impl DeclaredRecipe for BackupHistory {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mssql.backup-history"),
        version: 3,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        editions: CATALOG_EDITIONS,
        rights: rights::BACKUP_HISTORY,
        without_rights: WithoutRights::Refused,
        parts: &[],
        limit: CaptureLimit::Source(bounded_budget),
        cost: Cost::Unmeasured("not measured yet"),
        repeats: Repeats::WhenAsked,
        on_standby: OnStandby::Answers,
        builtin_safety: false,
        measured_profile: false,
        sql: DeclaredSql {
            admission: Admission::State(&[Owner::InstanceEpoch, Owner::AzureIdentity]),
            statements: |_, _| Ok(statements()),
        },
    };
    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        use crate::backup_history::fixture::{azure_row, metadata_row, msdb_row};
        vec![vec![
            (&["layout_available"], vec![metadata_row(5, crate::plan_cache::reads::cache_entry_memory::fixture::AT)]),
            (&["sys.dm_database_backups"], vec![azure_row()]),
            (&["msdb.dbo.backupset"], vec![msdb_row()]),
        ]]
    }
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({
            "backup_type": "database",
            "initiator_user_name": "historical-user",
            "size_bytes": "18446744073709551616",
        })
    }
}

impl OwnRead for BackupHistory {
    const SELECTS: Selects = Selects::Dataset(DatasetFields::Native(MssqlDataset::BackupHistory));
    const SOURCES: &'static [&'static str] = &[SOURCE];
    const READER: Reader = Reader::BackupHistory;
    const PLAIN_SUBJECT: PlainSubject = PlainSubject::Any;
}

impl FillsDataset for BackupHistory {
    const CAPTURES: Captures<Self> = Captures {
        of: CapturesOf::THIS,
        streams: SAMPLES,
        plain_subject: PlainSubject::Any,
        complete_without_scope: true,
        unscoped: Unscoped::Always(UnscopedRead::Refused),
        answered_by: None,
        read_by: ScanUse::Read(DatabaseAnalysis::LastFullBackup),
    };
}

impl ReadRow for MssqlBackupHistoryObservation {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;
    fn key(&self) -> Result<String> {
        self.key()
    }
    fn is_valid(&self) -> bool {
        self.is_valid()
    }
}

fn statements() -> Vec<String> {
    let profiles = [MssqlBackupHistoryProfile::AzureSqlDatabase, MssqlBackupHistoryProfile::SqlServerMsdb];
    let owners = [IdentityDetail::Endpoint, IdentityDetail::AzureDatabase];
    let mut statements = owners.map(|owner| local_source::query(owner, Detail::Authority)).to_vec();
    statements.extend(profiles.into_iter().flat_map(|profile| [metadata_sql(profile), history_sql(profile)]));
    under_load(statements)
}

impl FrozenRequest for BackupHistory {
    type Capture = Capture;
    fn capture(self, Opening { budget, host, port, .. }: Opening) -> Result<Capture> {
        Ok(Capture { host, port, limit: budget.max_snapshot_rows, original: None })
    }
}

#[async_trait::async_trait]
impl crate::session::FrozenDeclaration for Capture {
    type Frame = BackupHistoryFrame;

    async fn observe<S: SqlServerSession>(&mut self, io: &mut S) -> Result<BackupHistoryFrame> {
        self.original = None;
        let authority = Authority::read(io, &self.host, self.port).await?;
        let before = super::metadata(io, &authority).await?;
        let initial = before.witness(&authority, authority.at(), &before.observed_at)?;
        let limit = self.limit;
        let points = Self::read(io, &authority, &before, &initial, limit).await;
        if let Err(error) = &points
            && stops_remaining_reads(error)
        {
            return Err(error.clone());
        }
        let after = super::metadata(io, &authority).await?;
        initial.recheck(&after.witness(&authority, &before.observed_at, &after.observed_at)?)?;
        let completed = before.witness(&authority, authority.at(), &after.observed_at)?;
        let context = NativeReadContext {
            target: authority.database().into(),
            partition: authority.partition()?,
            observed_from: authority.at().into(),
            observed_until: after.observed_at,
            database_writable: Some(authority.writable()?),
        };
        if !before.scope.matches_context(&context) {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        let (records, coverage) = match points {
            Ok(points) => {
                // Validate the complete returned roster, including lookahead, before retaining a bounded prefix.
                let retained = completed.retained_prefix(&points, limit)?.len();
                let overflow = points.len() > retained;
                let records = points
                    .into_iter()
                    .take(retained)
                    .enumerate()
                    .map(|(position, point)| completed.into_original(point, &before.scope, position as u32 + 1))
                    .collect::<Result<Vec<_>>>()?;
                let coverage =
                    StateSourceCoverage::partial(SOURCE.into(), records.len() as u32, WhyPartial::KeptHistory)
                        .with_part(overflow.then_some(SourcePart::FirstRows { of: None }));
                (records, coverage)
            }
            Err(error) => (Vec::new(), source_failure(SOURCE.into(), error, crate::rights::BACKUP_HISTORY.named)?),
        };
        self.original = Some((authority, completed));
        Ok(BackupHistoryFrame { context, scope: before.scope, coverage, records })
    }

    async fn verify<S: SqlServerSession>(&self, io: &mut S) -> Result<bool> {
        let (original, witness) = self.original.as_ref().ok_or_else(invalid_data)?;
        let after = original.recheck(io, &self.host, self.port).await?;
        if !original.same_source(&after) || ObservationBounds::new(witness.observed_until(), after.at()).is_none() {
            return Ok(false);
        }
        let final_metadata = super::metadata(io, &after).await?;
        Ok(final_metadata
            .witness(&after, after.at(), &final_metadata.observed_at)
            .and_then(|checked| witness.recheck(&checked))
            .is_ok())
    }
}
