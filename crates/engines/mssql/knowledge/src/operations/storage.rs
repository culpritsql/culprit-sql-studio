//! Native rows from the SQL Server operational scan and selected storage sources.
use crate::{
    facts::snapshot::SnapshotSample,
    resources::{
        files::MssqlDatabaseFile,
        space::{
            SpaceReading,
            read::{StoragePoint, StorageSample},
        },
    },
    row::{NativeRow, integer, invalid_data},
    suspect_pages::SuspectPageSample,
};
use culprit_model::{
    Coverage, Result, Source,
    coverage::{ChosenBy, SourcePart, UnreadCount},
    resources::SequenceCapacity,
};
mod scan;
pub use scan::StorageScan;

#[derive(Clone)]
pub struct SequenceReading {
    pub key: String,
    pub capacity: SequenceCapacity,
}

#[derive(Clone)]
pub enum OperationalRows {
    Spaces(Vec<SpaceReading>),
    Files {
        spaces: Vec<SpaceReading>,
        files: Vec<MssqlDatabaseFile>,
        unread_counts: Vec<UnreadCount>,
    },
    /// Those closest to their end, and how many there are.
    Sequences {
        rows: Vec<SequenceReading>,
        all: u64,
    },
    SuspectPages(SuspectPageSample),
}

/// One row of an operational read, for the caller that keeps it.
pub enum OperationalRow {
    Allocation(SpaceReading),
    File { key: String, file: MssqlDatabaseFile },
    Sequence(SequenceReading),
}

impl OperationalRows {
    pub(super) fn require_source(&self, source: &str) -> Result<()> {
        let matches = match self {
            Self::Spaces(_) => source == LOG_CAPACITY.name || source == crate::sources::TEMP_CAPACITY.name,
            Self::Files { .. } => source == FILE_CAPACITY.name,
            Self::Sequences { .. } => source == crate::sources::SEQUENCE_CAPACITY.name,
            // The typed suspect-pages read retains history separately from measured capacity.
            Self::SuspectPages(_) => false,
        };
        matches.then_some(()).ok_or_else(invalid_data)
    }

    /// The rows as `bind` keeps them. A row that isn't valid afterwards refuses the whole read.
    pub fn into_samples<Row: SnapshotSample>(
        self,
        source: &str,
        bind: impl Fn(OperationalRow) -> Row,
    ) -> Result<Vec<Row>> {
        self.require_source(source)?;
        let mut points = Vec::with_capacity(self.row_count());
        let allocation = |reading| bind(OperationalRow::Allocation(reading));
        match self {
            Self::Spaces(rows) => points.extend(rows.into_iter().map(allocation)),
            Self::Files { spaces, files, .. } => {
                points.extend(spaces.into_iter().map(allocation));
                for file in files {
                    points.push(bind(OperationalRow::File { key: file.key()?, file }));
                }
            }
            Self::Sequences { rows, .. } => {
                points.extend(rows.into_iter().map(|reading| bind(OperationalRow::Sequence(reading))));
            }
            Self::SuspectPages(_) => return Err(invalid_data()),
        }
        if !points.iter().all(|point| point.is_valid()) {
            return Err(invalid_data());
        }
        Ok(points)
    }

    /// Capacity rows stay with their owner. Sequences and suspect pages are different reads.
    pub fn into_storage(self, source: &str) -> Result<Vec<StorageSample>> {
        self.require_source(source)?;
        let (spaces, files) = match self {
            Self::Spaces(spaces) => (spaces, Vec::new()),
            Self::Files { spaces, files, .. } => (spaces, files),
            Self::Sequences { .. } | Self::SuspectPages(_) => return Err(invalid_data()),
        };
        let sample = |key, body| StorageSample { source: source.into(), key, body };
        let mut points: Vec<_> =
            spaces.into_iter().map(|row| sample(row.key, StoragePoint::OperationalSpace(row.space))).collect();
        for file in files {
            points.push(sample(file.key()?, StoragePoint::DatabaseFile(Box::new(file))));
        }
        if !points.iter().all(StorageSample::is_valid) {
            return Err(invalid_data());
        }
        Ok(points)
    }

    pub fn unread_counts(&self) -> &[UnreadCount] {
        match self {
            Self::Files { unread_counts, .. } => unread_counts,
            Self::Spaces(_) | Self::Sequences { .. } | Self::SuspectPages(_) => &[],
        }
    }

    /// What the answer lacks although nothing failed.
    pub fn part(&self) -> Option<SourcePart> {
        match self {
            Self::Sequences { rows, all } if *all > rows.len() as u64 => {
                Some(SourcePart::Chosen { of: *all, by: ChosenBy::ClosestToEnd })
            }
            Self::SuspectPages(point) => point.row.part(),
            Self::Spaces(_) | Self::Files { .. } | Self::Sequences { .. } => None,
        }
    }

    pub fn row_count(&self) -> usize {
        match self {
            Self::Spaces(rows) => rows.len(),
            Self::Files { spaces, files, .. } => spaces.len() + files.len(),
            Self::Sequences { rows, .. } => rows.len(),
            Self::SuspectPages(_) => 1,
        }
    }

    pub fn matches_database(&self, database: &str) -> bool {
        let local = |reading: &SpaceReading| reading.space.database.as_deref().is_none_or(|name| name == database);
        match self {
            Self::Spaces(spaces) => spaces.iter().all(local),
            Self::Files { spaces, files, .. } => {
                spaces.iter().all(local) && files.iter().all(|file| file.database == database)
            }
            Self::Sequences { .. } => true,
            Self::SuspectPages(point) => point.row.database == database,
        }
    }
}
impl SequenceReading {
    pub fn decode(row: &NativeRow) -> Result<Self> {
        let required = |column| crate::row::text(row, column);
        let cycles = match integer(row, "cycles")? {
            0 => false,
            1 => true,
            _ => return Err(invalid_data()),
        };
        Ok(Self {
            key: required("native_id")?,
            capacity: SequenceCapacity {
                name: required("name")?,
                table: row.str("table_name"),
                current: required("current_value")?,
                increment: required("step")?,
                minimum: required("min_value")?,
                maximum: required("max_value")?,
                cycles,
                allocated: true,
            },
        })
    }
}

pub const LOG_CAPACITY: Source = Source {
    name: crate::pressure_checks::allocation::LOG_CAPACITY_SOURCE,
    reads: culprit_model::key!("provider.mssql.source.log_capacity"),
    delivers: &[],
    needs: crate::rights::SERVER_STATE.named,
};
pub const FILE_CAPACITY: Source = Source {
    name: crate::pressure_checks::allocation::FILE_CAPACITY_SOURCE,
    reads: culprit_model::key!("provider.mssql.source.file_capacity"),
    delivers: &[],
    needs: crate::rights::OPEN.named,
};

/// One query family after its connection has settled. Failures still own their source coverage.
pub struct SettledOperation {
    pub source: &'static Source,
    pub result: Result<OperationalRows>,
}

pub struct OperationalScan {
    pub target: culprit_protocol::CollectionTarget,
    pub context: Result<culprit_protocol::ObservationReadContext>,
    pub read_complete: bool,
    pub reads: Vec<SettledOperation>,
    pub suspect_pages: Option<crate::suspect_pages::SuspectPagesRead>,
    pub coverage: Coverage,
}
