//! What the database is set to. Without the read, the scan still says how it ended.
use super::explained;
use crate::{
    catalog::database_properties::{DATABASE_PROPERTIES_SOURCE, DatabasePropertiesReport, explain, missing_original},
    facts::scan::{self, OwnScan},
};
use culprit_check_kit::own_reports::{Refused, ReportContext};
use culprit_model::message;

pub fn scanned<Scan: OwnScan>(
    context: &ReportContext<'_>,
    scan: &Scan,
) -> Option<Result<DatabasePropertiesReport, Refused>> {
    let Some(read) = scan::database_properties(scan) else {
        return context.source(DATABASE_PROPERTIES_SOURCE).map(|source| Ok(missing_original(source.state)));
    };
    let report = explain(read, context.access.resolved());
    explained(DATABASE_PROPERTIES_SOURCE, message!("view.database_properties.invalid"), report)
}
