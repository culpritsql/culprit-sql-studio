mod declared;
#[cfg(any(test, feature = "native-test-support"))]
mod fixture;
pub use declared::QueryCompilation;

use crate::query_store::RecordedMode;
use crate::query_store::compilation::MssqlQueryCompilation;
use crate::query_store::reads::costs;
use crate::query_store::reads::reader::ids_parameter;
use crate::row::{NativeRow, RowError, optional_text};
use crate::session::{ReadError, SqlServerSession, StreamQuery};
use crate::source_read::logical::{LogicalFocus, RecordedQuery};
use culprit_model::{Result, error::SourceRefusal};
use culprit_protocol::{CollectionBudget, CollectionStop, QueryIdGeneration};

pub const RECORDING_SQL: &str =
    "SELECT /* culprit */ TOP (1) o.actual_state_desc FROM sys.database_query_store_options o OPTION(MAXDOP 1)";

pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        page_rows: 64,
        max_snapshot_rows: costs::RECORDED_COMPILATIONS as u32,
        max_queries: 16,
        page_bytes: 512 * 1024,
        total_bytes: 4 * 1024 * 1024,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 5_000,
        ..CollectionBudget::upper_limits()
    })
}
/// Which queries one read asks for.
pub enum CompilationLayout {
    /// The first ones that Query Store has, for an export.
    Recorded,
    /// The one that a failed run names.
    Query(String),
    /// After a compile wait. The waiting request has no query in Query Store yet.
    Heaviest,
}
impl CompilationLayout {
    pub fn of(focus: Option<&LogicalFocus>) -> Result<Self> {
        let Some(focus) = focus else { return Ok(Self::Recorded) };
        let Some(RecordedQuery { id, .. }) = &focus.query else { return Ok(Self::Heaviest) };
        ids_parameter(std::slice::from_ref(id))?;
        Ok(Self::Query(id.clone()))
    }
    pub fn statement(&self, limit: usize) -> Result<StreamQuery> {
        let (sql, parameters, row_limit) = match self {
            Self::Recorded => (costs::compilation_snapshot_sql(), vec![], costs::RECORDED_COMPILATIONS + 1),
            Self::Query(id) => (costs::compilation_sql(), vec![ids_parameter(std::slice::from_ref(id))?], limit),
            Self::Heaviest => (costs::heaviest_compilations_sql(), vec![], costs::HEAVIEST_COMPILATIONS + 1),
        };
        Ok(StreamQuery { sql, parameters, row_limit })
    }
    /// How many rows are kept when the server has more. The others only say that there are more.
    pub fn most_kept(&self) -> Option<usize> {
        match self {
            Self::Recorded => Some(costs::RECORDED_COMPILATIONS),
            Self::Query(_) => None,
            Self::Heaviest => Some(costs::HEAVIEST_COMPILATIONS),
        }
    }
    pub fn decode(&self, row: &NativeRow, query_ids: &QueryIdGeneration) -> Result<MssqlQueryCompilation, RowError> {
        let compilation = crate::query_store::compilation::Compilation::decode(row)?;
        if matches!(self, Self::Query(id) if id != &compilation.identity.query_id) {
            return Err(CollectionStop::SourceChanged.error().into());
        }
        Ok(compilation.observation(query_ids))
    }
}

/// Whether Query Store records what is compiled now. When it doesn't, SQL Server answers with old queries or with none,
/// and reports no error.
pub enum Recording {
    On,
    /// With the setting that would switch it on. It is missing when the server names a state that has none.
    Off(Option<SourceRefusal>),
}

pub async fn recording(io: &mut impl SqlServerSession) -> Result<Recording> {
    let rows = io.query(RECORDING_SQL, vec![], 1).await.map_err(ReadError::into_error)?;
    let state = rows.first().map(|row| optional_text(row, "actual_state_desc")).transpose()?.flatten();
    Ok(match state.as_deref().and_then(RecordedMode::from_setting) {
        Some(RecordedMode::Readable(mode)) if mode.accepts_local_capture() => Recording::On,
        Some(RecordedMode::Readable(_)) => {
            Recording::Off(Some(SourceRefusal::switched_off("QUERY_STORE (OPERATION_MODE = READ_WRITE)")))
        }
        Some(RecordedMode::Off) => Recording::Off(Some(SourceRefusal::switched_off("QUERY_STORE"))),
        None => Recording::Off(None),
    })
}

impl<S: SqlServerSession> super::reader::Reader<S> {
    /// Query Store's database-wide aggregate has its own measurement window.
    pub async fn database_compiles(&mut self) -> Result<Vec<culprit_model::resources::Signal>> {
        self.require_compilation_profile()?;
        let rows = self.read(&costs::database_compilation_sql(), vec![], 1).await?;
        aggregate_signals(&rows)
    }
}

fn aggregate_signals(rows: &[NativeRow]) -> Result<Vec<culprit_model::resources::Signal>> {
    use crate::row::{invalid_data, optional_nonnegative_number, optional_text};

    let row = match rows {
        [] => return Ok(Vec::new()),
        [row] => row,
        _ => return Err(invalid_data()),
    };
    let count = optional_nonnegative_number(row, "compiles")?;
    let duration = optional_nonnegative_number(row, "compile_ms")?;
    let first = optional_text(row, "first_compile")?;
    let last = optional_text(row, "last_compile")?;
    let (Some(count), Some(duration), Some(first), Some(last)) = (count, duration, first, last) else {
        return Ok(Vec::new());
    };
    if count.fract() != 0.0 || culprit_model::ObservationBounds::new(&first, &last).is_none() {
        return Err(invalid_data());
    }
    Ok(crate::resources::scan_pressure::signals::compile_signals(count, duration, &first, &last))
}

#[cfg(test)]
mod aggregate_tests {
    use super::*;
    use crate::row::Val;
    fn aggregate(count: Val, first: Val, last: Val) -> NativeRow {
        NativeRow::of(&[
            ("compiles", count),
            ("compile_ms", Val::Float(5.5)),
            ("first_compile", first),
            ("last_compile", last),
        ])
    }
    #[test]
    fn database_compilation_totals_require_one_numeric_row_with_ordered_bounds() {
        let start = || Val::Text("2020-01-01T06:00:00Z".into());
        let end = || Val::Text("2020-01-01T06:00:01Z".into());
        let row = || aggregate(Val::Float(10.0), start(), end());
        assert_eq!(aggregate_signals(&[row()]).unwrap().len(), 2);
        assert!(aggregate_signals(&[row(), row()]).is_err());
        assert!(aggregate_signals(&[aggregate(Val::Int(1), end(), start())]).is_err());
        for malformed in
            [Val::Text("5".into()), Val::Float(-1.0), Val::Float(1.5), Val::Float(f64::NAN), Val::Bool(true)]
        {
            assert!(aggregate_signals(&[aggregate(malformed, start(), end())]).is_err());
        }
    }
    #[test]
    fn missing_compile_measurements_never_become_zeroes_or_empty_timestamps() {
        assert!(aggregate_signals(&[]).unwrap().is_empty());
        assert!(aggregate_signals(&[aggregate(Val::Null, Val::Null, Val::Null)]).unwrap().is_empty());
        assert!(aggregate_signals(&[aggregate(Val::Int(1), Val::Null, Val::Null)]).unwrap().is_empty());
        assert!(aggregate_signals(&[NativeRow::of(&[])]).is_err());
    }
}
