//! Both scopes render the same publication/membership guards. Native dialect syntax stays here.
use crate::{catalog::SchemaCatalog, projection::ScalarType, schema::Schema};
use culprit_evidence::analytical::semantics::EligibilityScope;
fn columns(schema: &Schema) -> String {
    schema.columns().iter().map(|column| column.name.as_str()).collect::<Vec<_>>().join(", ")
}
fn restore(schema: &Schema) -> String {
    let conversions = schema
        .columns()
        .iter()
        .filter_map(|column| match column.kind {
            ScalarType::JsonContainer => Some(format!("{}=todynamic({})", column.name, column.name)),
            ScalarType::ExactCounter => Some(format!("{}=todecimal({})", column.name, column.name)),
            _ => None,
        })
        .collect::<Vec<_>>();
    if conversions.is_empty() { String::new() } else { format!("| extend {}", conversions.join(", ")) }
}
fn scope(template: &str, selection: EligibilityScope) -> String {
    let (argument, value, filter, membership, mismatch) = match selection {
        EligibilityScope::Resource => ("resource:string,", "resource,", "ResourceId == resource", "", ""),
        EligibilityScope::Namespace => {
            ("", "", "true", " PublishedResource=ResourceId,", " or ResourceId != PublishedResource")
        }
    };
    let template = match selection {
        EligibilityScope::Resource => template.to_string(),
        EligibilityScope::Namespace => template.replacen(".create function", ".create-or-alter function", 1),
    };
    template
        .replace("$SCOPE", selection.suffix())
        .replace("$RESOURCE_ARG", argument)
        .replace("$RESOURCE_VALUE", value)
        .replace("$RESOURCE_FILTER", filter)
        .replace("$RESOURCE_MEMBERSHIP", membership)
        .replace("$RESOURCE_MISMATCH", mismatch)
}
pub(crate) fn published(catalog: &SchemaCatalog, selection: EligibilityScope) -> String {
    publications(
        catalog,
        selection,
        "CulpritPublished$SCOPEV1(contract:string,store:string,$RESOURCE_ARGcaptured_from:datetime,asof:datetime) {",
        "ContractId == contract and RecoveryStoreId == store and $RESOURCE_FILTER",
        "true",
        "captured_from",
    )
}
/// The publications that a query chooses. `archive` says in simple conditions where copies of a range can be, and those
/// are compared before `chosen` takes some of the ranges: a condition on one copy must not hide that another differs.
pub(crate) fn published_where(
    catalog: &SchemaCatalog,
    opening: &str,
    archive: &str,
    chosen: &str,
    since: &str,
) -> String {
    publications(catalog, EligibilityScope::Namespace, opening, archive, chosen, since).trim_end().into()
}
fn publications(
    catalog: &SchemaCatalog,
    selection: EligibilityScope,
    opening: &str,
    archive: &str,
    chosen: &str,
    since: &str,
) -> String {
    let schema = catalog.publication();
    let template = include_str!("kql/published.kql")
        .replace("$OPENING", opening)
        .replace("$ARCHIVE", archive)
        .replace("$CHOSEN", chosen)
        .replace("$SINCE", since);
    scope(&template, selection)
        .replace("$PROJECTION", &schema.verification_projection())
        .replace("$COLUMNS", &columns(schema))
        .replace("$RESTORE", &restore(schema))
        .replace("$SCHEMA", catalog.digest())
}
pub(crate) fn eligible(schema: &Schema, selection: EligibilityScope) -> String {
    membership(
        schema,
        selection,
        "$TABLE$SCOPEEligible(contract:string,store:string,$RESOURCE_ARGcaptured_from:datetime,asof:datetime) {",
        "CulpritPublished$SCOPEV1(contract,store,$RESOURCE_VALUEcaptured_from,asof)",
        "ContractId == contract and $RESOURCE_FILTER\n    | where CollectedUntil >= captured_from and CollectedUntil <= asof",
    )
}
/// The rows of only the published ranges that a query names. `function` is the name with its arguments, and `rows` says
/// where to look for them: a row whose range isn't among `published` never counts. This keeps nothing for a second use,
/// because Kusto works it out again for each of them when the caller keeps the rows.
pub(crate) fn eligible_among(schema: &Schema, function: &str, published: &str, rows: &str) -> String {
    membership(schema, EligibilityScope::Namespace, &format!("{function} {{"), published, rows)
}
fn membership(schema: &Schema, selection: EligibilityScope, opening: &str, published: &str, rows: &str) -> String {
    let template = include_str!("kql/eligible.kql")
        .replace("$OPENING", opening)
        .replace("$PUBLISHED", published)
        .replace("$ROWS", rows);
    scope(&template, selection)
        .replace("$TABLE", schema.table())
        .replace("$PROJECTION", &schema.verification_projection())
        .replace("$COLUMNS", &columns(schema))
        .replace("$RESTORE", &restore(schema))
}
pub(crate) fn rows(schema: &Schema, selection: EligibilityScope, revisions: bool) -> String {
    if revisions {
        return scope(include_str!("kql/revisions.kql"), selection)
            .replace("$TABLE", schema.table())
            .replace("$COLUMNS", &columns(schema));
    }
    let name = format!("{}{}", schema.table(), selection.suffix());
    let (argument, value) = match selection {
        EligibilityScope::Resource => ("resource:string,", "resource,"),
        EligibilityScope::Namespace => ("", ""),
    };
    let create = match selection {
        EligibilityScope::Resource => ".create function",
        EligibilityScope::Namespace => ".create-or-alter function",
    };
    format!(
        "{create} {name}Rows(contract:string,store:string,{argument}captured_from:datetime,asof:datetime) {{ {name}Eligible(contract,store,{value}captured_from,asof) }}"
    )
}
