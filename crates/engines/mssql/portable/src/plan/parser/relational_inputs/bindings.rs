//! A closed original SQL/Object map. Expanded views, synonyms, functions and ambiguous access paths cannot supply
//! another scope's variable kind merely because its Table or Alias has the same spelling.
use super::{LocalName, Node};
use crate::plan::sql::{
    MssqlRelationName, MssqlRelationReference, mssql_redacted_relational_references, mssql_relational_references,
};
use culprit_model::sql::lexer::identifier_parts;
use std::collections::{BTreeMap, BTreeSet};

pub(super) enum Namespace<'a> {
    Unknown,
    Original(&'a str),
    Retained,
}

pub(super) fn parameters(statement: Node<'_, '_>, namespace: Namespace<'_>) -> Option<BTreeMap<u32, String>> {
    let text = statement.attribute("StatementText")?;
    let references = match &namespace {
        Namespace::Retained => mssql_redacted_relational_references(text),
        Namespace::Unknown | Namespace::Original(_) => mssql_relational_references(text),
    }?;
    // Stored XML removes native database names. An authenticated outer target cannot reconstruct those names;
    // positive archived named-relation binding needs typed proof retained before redaction.
    if matches!(namespace, Namespace::Unknown)
        && references.iter().any(|reference| matches!(reference.name, MssqlRelationName::Named(_)))
    {
        return None;
    }
    let mut ids = BTreeSet::new();
    for relop in statement.descendants().filter(|node| node.has_tag_name_local("RelOp")) {
        if !ids.insert(relop.attribute("NodeId")?.parse::<u32>().ok()?) {
            return None;
        }
    }
    let mut populations = vec![0usize; references.len()];
    let mut bound = BTreeMap::new();
    for object in statement.descendants().filter(|node| node.has_tag_name_local("Object")) {
        let operator = object.parent()?;
        if !matches!(operator.tag_name().name(), "TableScan" | "IndexScan")
            || super::super::children(operator, "Object").count() != 1
        {
            return None;
        }
        let relop = operator.parent().filter(|node| node.has_tag_name_local("RelOp"))?;
        if !matches!(
            super::super::node_kind(relop.attribute("PhysicalOp")?, relop.attribute("LogicalOp").unwrap_or_default()),
            culprit_model::plan::NodeKind::Scan | culprit_model::plan::NodeKind::Seek
        ) {
            return None;
        }
        if super::super::operator_element(relop) != Some(operator) || object.attribute("Server").is_some() {
            return None;
        }
        let native = NativeObject::read(object)?;
        let mut matching = references.iter().enumerate().filter(|(_, reference)| native.matches(reference, &namespace));
        let (at, reference) = matching.next()?;
        if matching.next().is_some() {
            return None;
        }
        populations[at] += 1;
        if let MssqlRelationName::Parameter(name) = &reference.name {
            bound.insert(relop.attribute("NodeId")?.parse().ok()?, name.clone());
        }
    }
    references
        .iter()
        .zip(populations)
        .all(|(reference, count)| {
            count > 0 && (!matches!(reference.name, MssqlRelationName::Parameter(_)) || count == 1)
        })
        .then_some(bound)
}

struct NativeObject {
    database: Option<String>,
    schema: Option<String>,
    table: String,
    alias: Option<String>,
}

impl NativeObject {
    fn read(object: Node<'_, '_>) -> Option<Self> {
        Some(Self {
            database: optional_identifier(object, "Database")?,
            schema: optional_identifier(object, "Schema")?,
            table: identifier(object.attribute("Table")?)?,
            alias: optional_identifier(object, "Alias")?,
        })
    }

    fn matches(&self, reference: &MssqlRelationReference, namespace: &Namespace<'_>) -> bool {
        let name_matches = match &reference.name {
            MssqlRelationName::Parameter(name) => self.table == *name,
            MssqlRelationName::Named(parts) => match parts.as_slice() {
                [schema, table] => {
                    self.matches_database(None, namespace)
                        && self.schema.as_ref() == Some(schema)
                        && self.table == *table
                }
                [database, schema, table] => {
                    self.matches_database(Some(database), namespace)
                        && self.schema.as_ref() == Some(schema)
                        && self.table == *table
                }
                _ => false,
            },
        };
        name_matches
            && match &reference.alias {
                Some(alias) => self.alias.as_ref() == Some(alias),
                None => self.alias.as_ref().is_none_or(|alias| alias == &self.table),
            }
    }

    fn matches_database(&self, explicit: Option<&str>, namespace: &Namespace<'_>) -> bool {
        match namespace {
            Namespace::Original(database) => self.database.as_deref() == Some(explicit.unwrap_or(database)),
            Namespace::Retained => self.database.is_some(),
            Namespace::Unknown => false,
        }
    }
}

fn optional_identifier(object: Node<'_, '_>, name: &str) -> Option<Option<String>> {
    match object.attribute(name) {
        Some(value) => identifier(value).map(Some),
        None => Some(None),
    }
}

fn identifier(value: &str) -> Option<String> {
    let mut parts = identifier_parts(value)?;
    (parts.len() == 1).then(|| parts.remove(0))
}

#[cfg(test)]
mod tests {
    use culprit_model::plan::plan_facts::{RelationalInput, RelationalInputKind, RelationalInputProvenance};

    use crate::plan::parser::parse_native_statement;

    const LOCAL_HASH_JOIN: &str = r#"
<ShowPlanXML><BatchSequence><Batch><Statements>
  <StmtSimple StatementText="DECLARE @BuildRows TABLE(id int)" />
  <StmtSimple StatementText="DECLARE @ProbeRows TABLE(id int)" />
  <StmtSimple StatementText="SELECT b.id FROM @BuildRows b JOIN @ProbeRows p ON b.id=p.id">
    <QueryPlan>
      <RelOp NodeId="0" PhysicalOp="Hash Match" LogicalOp="Inner Join" Parallel="0">
        <Hash>
          <HashKeysBuild><ColumnReference Table="[@BuildRows]" Alias="[b]" Column="id" /></HashKeysBuild>
          <HashKeysProbe><ColumnReference Table="[@ProbeRows]" Alias="[p]" Column="id" /></HashKeysProbe>
          <RelOp NodeId="1" PhysicalOp="Table Scan"><TableScan><Object Table="[@BuildRows]" Alias="[b]" /></TableScan></RelOp>
          <RelOp NodeId="2" PhysicalOp="Table Scan"><TableScan><Object Table="[@ProbeRows]" Alias="[p]" /></TableScan></RelOp>
        </Hash>
      </RelOp>
    </QueryPlan>
  </StmtSimple>
</Statements></Batch></BatchSequence></ShowPlanXML>"#;

    #[test]
    fn invalid_native_node_ids_withhold_binding_and_hash_build_before_wire_lifting() {
        let valid = parse_native_statement(LOCAL_HASH_JOIN, None).unwrap().plan.root;
        let local = RelationalInput {
            kind: RelationalInputKind::LocalTableVariable,
            provenance: RelationalInputProvenance::NativeDeclaration,
        };
        assert_eq!(valid.facts.hash_build_input, Some(1));
        assert_eq!(valid.children.len(), 2);
        assert!(valid.children.iter().all(|node| node.facts.relational_input == Some(local)));

        let unresolved =
            RelationalInput { kind: RelationalInputKind::Unknown, provenance: RelationalInputProvenance::Unresolved };
        for (case, attribute, probe_id) in
            [("duplicate child NodeId", r#"NodeId="1""#, 1), ("missing child NodeId", "", 0)]
        {
            let xml = LOCAL_HASH_JOIN.replacen(r#"NodeId="2""#, attribute, 1);
            let root = parse_native_statement(&xml, None).unwrap().plan.root;
            assert_eq!(root.id, 0, "{case}");
            assert_eq!(root.children.len(), 2, "{case}");
            assert_eq!(root.children[1].id, probe_id, "{case}");
            assert_eq!(root.facts.hash_build_input, None, "{case}");
            assert!(root.children.iter().all(|node| node.facts.relational_input == Some(unresolved)), "{case}");
        }
    }
}
