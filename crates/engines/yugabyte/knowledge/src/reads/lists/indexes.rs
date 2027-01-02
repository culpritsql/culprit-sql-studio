//! The indexes, with how often this node read each of them.
use super::CATALOG_LIMIT;
use crate::{
    catalog_scan::{OriginalCatalogRow, OriginalRelation},
    family::{declared::Recipe, rights::OPEN},
    own_scans::NodeAnalysis,
    reads::declaration::{Asked, DeclaredRecipe, ListRead, Whose, WithoutRows},
};
#[cfg(any(test, feature = "native-test-support"))]
use crate::{
    family::{
        index_builds, index_parts,
        scripted::{Answers, row},
    },
    reads::{members, recorded},
};
use culprit_model::{Result, releases::Releases};
use culprit_protocol::{
    CollectionBudget, RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
    text_query::{ArrayParameter, Row},
};

/// How often a node read an index costs nothing that could be measured on a node of 2026.1 with 1,200 indexes. One more
/// question than for the tables says which other nodes count for themselves.
const LIMIT: CollectionBudget = CollectionBudget { max_queries: 5, ..CATALOG_LIMIT };

pub struct Indexes;

impl DeclaredRecipe for Indexes {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("yugabyte.indexes"),
        version: 4,
        purpose: RecipePurpose::Baseline,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::WithoutNumbers(
            Releases::Every,
            "One statement took up to 894 ms on 2025.2 and 844 on 2026.1 beside work that kept 93 to 95 % of the \
             processors busy, and never more than 167 otherwise.",
        ),
        on_standby: OnStandby::Answers,
        sources: &["pg_index"],
        limit: LIMIT,
        rights: OPEN,
    };
    const READ_BY: ScanUse<NodeAnalysis> = ScanUse::Shared;

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        let index = |oid, name, scans| {
            row(&[
                ("native_id", Some(oid)),
                (index_builds::ANSWER, None),
                (index_parts::MISSING, None),
                ("schema_name", Some("shop")),
                ("name", Some(name)),
                ("table_name", Some("orders")),
                ("relation_oid", Some("23")),
                ("access_method", Some("lsm")),
                ("primary", Some("f")),
                ("unique", Some("f")),
                ("ready", Some("t")),
                ("valid", Some("t")),
                ("key_numbers", Some("2")),
                ("key_count", Some("1")),
                ("attribute_count", Some("1")),
                ("options", Some("0")),
                ("native_opclasses", Some("1978")),
                ("native_collations", Some("0")),
                ("key_opclasses", None),
                ("partition_of", None),
                ("expression_md5", None),
                ("predicate_md5", None),
                ("idx_scan", Some(scans)),
                ("counted_since", Some("2020-01-01T05:00:00Z")),
                ("all_rows", Some("2")),
            ])
        };
        let node = |id, host| row(&[("node", Some(id)), ("host", Some(host))]);
        let nodes = [node(recorded::NODE, "first"), node(recorded::OTHER_NODE, "second")];
        let indexes = [index("25", "orders_at", "7"), index("26", "orders_note", "310224")];
        vec![Answers::default().to([members::sql()], nodes).to(["AS idx_scan"], indexes)]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({"properties": {"name": "orders_note", "access_method": "lsm"}})
    }
}

impl ListRead for Indexes {
    type Row = OriginalCatalogRow;
    const WHOSE: Whose = Whose::CountedByNode;
    const WITHOUT_ROWS: WithoutRows = WithoutRows::NoneThere;
    const ALL_ROWS: Option<fn(&Row) -> Result<u64>> = Some(OriginalRelation::all_rows);

    fn sql(asked: &Asked<'_>) -> Result<String> {
        Ok(OriginalRelation::Index.sql(asked.rows))
    }

    fn parameter() -> Option<ArrayParameter> {
        None
    }

    fn decode(row: &Row, asked: &Asked<'_>) -> Result<OriginalCatalogRow> {
        OriginalRelation::Index.decode(row, asked.server.oid)
    }
}
