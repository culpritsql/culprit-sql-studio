//! Table contention and lock escalation must name the same admitted application statements.
use culprit_check_kit::statement_handle::{AppStatement, TableTarget};
use culprit_model::SnapshotBase;
use culprit_mssql_portable::plan::MssqlPlanFacts;

pub struct IndexWorkload<'a> {
    pub(crate) base: &'a SnapshotBase,
    pub(crate) statements: Vec<AppStatement<'a, MssqlPlanFacts>>,
}

impl<'a> IndexWorkload<'a> {
    pub fn new(base: &'a SnapshotBase, statements: Vec<AppStatement<'a, MssqlPlanFacts>>) -> Self {
        Self { base, statements }
    }

    pub(crate) fn target(&self, schema: &str, table: &str) -> TableTarget {
        let fields = self.base.fields();
        TableTarget::from_catalog(
            &fields.server.database,
            schema,
            table,
            fields.tables.iter().map(|row| (row.schema.as_str(), row.name.as_str())),
        )
    }
}
