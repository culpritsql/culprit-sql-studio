use crate::query_store::compilation::MssqlQueryCompilation;
use crate::query_store::reads::costs;
use crate::query_store::reads::reader::ids_parameter;
use crate::row::NativeRow;
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;
use culprit_protocol::{CollectionBudget, CollectionStop};

pub fn bounded_budget(caller: &CollectionBudget) -> CollectionBudget {
    caller.intersection(&CollectionBudget {
        page_rows: 64,
        max_snapshot_rows: 256,
        max_queries: 16,
        page_bytes: 512 * 1024,
        total_bytes: 4 * 1024 * 1024,
        statement_timeout_ms: 1_000,
        total_timeout_ms: 5_000,
        ..CollectionBudget::upper_limits()
    })
}
pub struct CompilationLayout {
    query_id: Option<String>,
}
impl CompilationLayout {
    pub fn new(query_id: Option<&str>) -> Result<Self> {
        let query_id = query_id.map(str::to_owned);
        if let Some(id) = &query_id {
            ids_parameter(std::slice::from_ref(id))?;
        }
        Ok(Self { query_id })
    }
    pub fn statement(&self, limit: usize) -> Result<(String, Vec<SqlParameter>)> {
        match &self.query_id {
            Some(id) => Ok((costs::compilation_sql(), vec![ids_parameter(std::slice::from_ref(id))?])),
            None => Ok((costs::compilation_snapshot_sql(), crate::sql_parameter::limit_parameter(limit)?)),
        }
    }
    pub fn decode(&self, row: &NativeRow) -> Result<MssqlQueryCompilation> {
        let compilation = crate::query_store::compilation::Compilation::decode(row)?;
        if self.query_id.as_ref().is_some_and(|id| id != &compilation.identity.query_id) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(compilation.observation())
    }
}

impl<S: crate::session::SqlServerSession> super::reader::Reader<S> {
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
