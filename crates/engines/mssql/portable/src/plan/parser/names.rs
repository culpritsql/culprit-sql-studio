use culprit_model::{PlanNodeNames, PlanRelationName, SqlIdent};
use roxmltree::Node;

pub(super) fn operator(object: Node) -> PlanNodeNames {
    PlanNodeNames {
        relation: relation(object),
        index: attribute(object, "Index"),
        alias: attribute(object, "Alias"),
        partition_parent: None,
    }
}

pub(super) fn relation(object: Node) -> Option<PlanRelationName> {
    let optional = |name| match object.attribute(name) {
        Some(raw) => decode(raw).map(Some),
        None => Some(None),
    };
    Some(PlanRelationName {
        catalog: optional("Database")?,
        schema: optional("Schema")?,
        relation: attribute(object, "Table")?,
    })
}

pub(super) fn attribute(node: Node, name: &str) -> Option<SqlIdent> {
    decode(node.attribute(name)?)
}

/// A Showplan name attribute holds one component, possibly quoted in SQL Server syntax.
fn decode(raw: &str) -> Option<SqlIdent> {
    let (open, close) = match raw.chars().next()? {
        '[' => ('[', ']'),
        '"' => ('"', '"'),
        _ => return SqlIdent::new(raw).ok(),
    };
    let mut chars = raw.strip_prefix(open)?.strip_suffix(close)?.chars();
    let mut decoded = String::new();
    while let Some(c) = chars.next() {
        if c == close && chars.next() != Some(close) {
            return None;
        }
        decoded.push(c);
    }
    SqlIdent::new(decoded).ok()
}

/// Evidence requires a single identifier component. An unquoted dot denotes a separate qualifier.
pub(super) fn optional_identifier(object: Node<'_, '_>, name: &str) -> Option<Option<String>> {
    match object.attribute(name) {
        Some(value) => identifier(value).map(Some),
        None => Some(None),
    }
}

pub(super) fn identifier(value: &str) -> Option<String> {
    let mut parts = culprit_model::sql::lexer::identifier_parts(value)?;
    (parts.len() == 1).then(|| parts.remove(0))
}
