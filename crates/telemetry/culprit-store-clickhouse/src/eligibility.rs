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
    let archive = format!("ContractId={{contract:String}} AND RecoveryStoreId={{store:String}} AND {resource}");
    let since = "{captured_from:DateTime64(9, 'UTC')}";
    publications(catalog, selection, "CulpritPublished$SCOPEV1", &archive, "1", since) + ONCE
}
/// A range that was delivered again has a second row with the same content. To find it among all ranges costs more than to
/// read them, so only the views that show a range do it.
const ONCE: &str = " LIMIT 1 BY RangeId";
/// The publications that a query chooses. `archive` says in simple conditions where copies of a range can be, and those
/// are compared before `chosen` takes some of the ranges: a condition on one copy must not hide that another differs.
pub(crate) fn published_where(catalog: &SchemaCatalog, view: &str, archive: &str, chosen: &str, since: &str) -> String {
    published_copies(catalog, view, archive, chosen, since) + ONCE
}
/// The same, but with every copy of a range: enough for whoever asks for the first, the last or the different ones, and
/// for the rows of a range.
pub(crate) fn published_copies(
    catalog: &SchemaCatalog,
    view: &str,
    archive: &str,
    chosen: &str,
    since: &str,
) -> String {
    publications(catalog, EligibilityScope::Namespace, view, archive, chosen, since)
}
fn publications(
    catalog: &SchemaCatalog,
    selection: EligibilityScope,
    view: &str,
    archive: &str,
    chosen: &str,
    since: &str,
) -> String {
    let template = include_str!("sql/published.sql")
        .trim_end()
        .replace("$VIEW", view)
        .replace("$ARCHIVE", archive)
        .replace("$CHOSEN", chosen)
        .replace("$SINCE", since);
    scope(&template, selection)
        .replace("$COLUMNS", &catalog.publication().column_names())
        .replace("$SCHEMA", catalog.digest())
}
pub(crate) fn eligible(schema: &Schema, selection: EligibilityScope) -> String {
    let template = include_str!("sql/eligible.sql").replace("$VIEW", "$TABLE$SCOPEEligible").replace("$CHOSEN", "1");
    membership(&template, schema, selection, &Published::by_view("CulpritPublished$SCOPEV1($ARGS)".into()))
}
/// Published ranges, for the templates that read their rows.
pub(crate) struct Published {
    /// The view that says which ranges are published whole and undisputed, with its arguments.
    pub(crate) view: String,
    /// The names of at least those ranges, as cheap as they are to have. A row of any other range fits no publication of
    /// the view, so a name too many costs time and changes nothing.
    pub(crate) ranges: String,
}
impl Published {
    /// Nothing cheaper than the view itself names its ranges.
    pub(crate) fn by_view(view: String) -> Self {
        Self { ranges: format!("(SELECT RangeId FROM {view})"), view }
    }
}
/// The rows that are `chosen` in only the publications that a query names. A batch is complete or not with all of its rows.
pub(crate) fn eligible_among(schema: &Schema, view: &str, published: &Published, chosen: &str) -> String {
    let template = include_str!("sql/eligible.sql").replace("$VIEW", view).replace("$CHOSEN", chosen);
    membership(&template, schema, EligibilityScope::Namespace, published)
}
/// How many rows each complete batch has, among the published ranges that a query names.
pub(crate) fn complete_batches(schema: &Schema, view: &str, published: &Published) -> String {
    let template = format!(
        "CREATE VIEW IF NOT EXISTS {view} AS\nWITH $COMPLETE_BATCHES\nSELECT RangeId,BatchId,FoundRows FROM Complete"
    );
    membership(&template, schema, EligibilityScope::Namespace, published)
}
/// ClickHouse plans a named subquery again wherever it is used, and that costs more than reading the rows. So each step
/// of this template and the view of the published ranges is used once.
fn membership(template: &str, schema: &Schema, selection: EligibilityScope, published: &Published) -> String {
    let template = template
        .replace("$COMPLETE_BATCHES", include_str!("sql/complete_batches.sql").trim_end())
        .replace("$PUBLISHED", &published.view)
        .replace("$AMONG", &published.ranges);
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
