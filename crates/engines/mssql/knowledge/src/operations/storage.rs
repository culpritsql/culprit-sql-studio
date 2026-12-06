//! Native rows from the SQL Server operational scan and selected storage sources.
use crate::{
    resources::{files::MssqlDatabaseFile, space::SpaceReading},
    row::{NativeRow, integer, invalid_data},
    suspect_pages::SuspectPageSample,
};
use culprit_model::{Coverage, Result, Source, resources::SequenceCapacity};
#[derive(Clone)]
pub struct SequenceReading {
    pub key: String,
    pub capacity: SequenceCapacity,
}

#[derive(Clone)]
pub enum OperationalRows {
    Spaces(Vec<SpaceReading>),
    Files { spaces: Vec<SpaceReading>, files: Vec<MssqlDatabaseFile> },
    Sequences(Vec<SequenceReading>),
    SuspectPages(SuspectPageSample),
}
impl OperationalRows {
    pub fn row_count(&self) -> usize {
        match self {
            Self::Spaces(rows) => rows.len(),
            Self::Files { spaces, files } => spaces.len() + files.len(),
            Self::Sequences(rows) => rows.len(),
            Self::SuspectPages(_) => 1,
        }
    }

    pub fn matches_database(&self, database: &str) -> bool {
        let local = |reading: &SpaceReading| reading.space.database.as_deref().is_none_or(|name| name == database);
        match self {
            Self::Spaces(spaces) => spaces.iter().all(local),
            Self::Files { spaces, files } => {
                spaces.iter().all(local) && files.iter().all(|file| file.database == database)
            }
            Self::Sequences(_) => true,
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
};
pub const FILE_CAPACITY: Source = Source {
    name: crate::pressure_checks::allocation::FILE_CAPACITY_SOURCE,
    reads: culprit_model::key!("provider.mssql.source.file_capacity"),
    delivers: &[],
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
