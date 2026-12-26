//! Native scope syntax wraps the same original publication/membership templates.
use crate::{catalog::SchemaCatalog, schema::Schema};
use culprit_evidence::analytical::semantics::EligibilityScope;
pub(crate) fn arguments(selection: EligibilityScope) -> String {
    let resource = match selection {
        EligibilityScope::Resource => "resource={resource:String}, ",
        EligibilityScope::Namespace => "",
    };
    format!(
        "contract={{contract:String}}, store={{store:String}}, {resource}captured_from={{captured_from:DateTime64(9, 'UTC')}}, asof={{asof:DateTime64(9, 'UTC')}}"
    )
}
fn scope(template: &str, selection: EligibilityScope) -> String {
    let template = match selection {
        EligibilityScope::Resource => template.to_string(),
        EligibilityScope::Namespace => template
            .replacen("CREATE VIEW IF NOT EXISTS", "CREATE OR REPLACE VIEW", 1)
            .replacen(" AS", " SQL SECURITY INVOKER AS", 1),
    };
    template.replace("$SCOPE", selection.suffix())
}
pub(crate) fn published(catalog: &SchemaCatalog, selection: EligibilityScope) -> String {
    let resource = match selection {
        EligibilityScope::Resource => "ResourceId={resource:String}",
        EligibilityScope::Namespace => "1",
    };
    let ranges = format!("ContractId={{contract:String}} AND RecoveryStoreId={{store:String}} AND {resource}");
    publications(catalog, selection, "CulpritPublished$SCOPEV1", &ranges, "{captured_from:DateTime64(9, 'UTC')}")
}
/// The publications that a query names. Its conditions reach the sort order of the table, so no other database is read.
pub(crate) fn published_where(catalog: &SchemaCatalog, view: &str, ranges: &str, since: &str) -> String {
    publications(catalog, EligibilityScope::Namespace, view, ranges, since)
}
fn publications(catalog: &SchemaCatalog, selection: EligibilityScope, view: &str, ranges: &str, since: &str) -> String {
    let template =
        include_str!("sql/published.sql").replace("$VIEW", view).replace("$RANGES", ranges).replace("$SINCE", since);
    scope(&template, selection)
        .replace("$COLUMNS", &catalog.publication().column_names())
        .replace("$SCHEMA", catalog.digest())
}
pub(crate) fn eligible(schema: &Schema, selection: EligibilityScope) -> String {
    let template = include_str!("sql/eligible.sql").replace("$VIEW", "$TABLE$SCOPEEligible");
    membership(&template, schema, selection, "CulpritPublished$SCOPEV1($ARGS)")
}
/// The rows of only the publications that a query names.
pub(crate) fn eligible_among(schema: &Schema, view: &str, published: &str) -> String {
    let template = include_str!("sql/eligible.sql").replace("$VIEW", view);
    membership(&template, schema, EligibilityScope::Namespace, published)
}
/// How many rows each complete batch has, among the published ranges that a query names.
pub(crate) fn complete_batches(schema: &Schema, view: &str, published: &str) -> String {
    let template = format!(
        "CREATE VIEW IF NOT EXISTS {view} AS\nWITH $COMPLETE_BATCHES\nSELECT RangeId,BatchId,FoundRows FROM Complete"
    );
    membership(&template, schema, EligibilityScope::Namespace, published)
}
/// ClickHouse plans a named subquery again wherever it is used, and that costs more than reading the rows. So each step
/// of this template is used once, and the published ranges twice.
fn membership(template: &str, schema: &Schema, selection: EligibilityScope, published: &str) -> String {
    let template = template
        .replace("$COMPLETE_BATCHES", include_str!("sql/complete_batches.sql").trim_end())
        .replace("$PUBLISHED", published);
    scope(&template, selection)
        .replace("$TABLE", schema.table())
        .replace("$COLUMNS", &schema.column_names())
        .replace("$ARGS", &arguments(selection))
}
pub(crate) fn rows(schema: &Schema, selection: EligibilityScope, revisions: bool) -> String {
    let template = if revisions {
        include_str!("sql/revisions.sql")
    } else {
        "CREATE VIEW IF NOT EXISTS $TABLE$SCOPERows AS SELECT $COLUMNS FROM $TABLE$SCOPEEligible($ARGS)"
    };
    scope(template, selection)
        .replace("$TABLE", schema.table())
        .replace("$COLUMNS", &schema.column_names())
        .replace("$ARGS", &arguments(selection))
}
