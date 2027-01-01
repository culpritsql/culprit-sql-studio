//! What the plans of a statement keep in tempdb.
use super::scripted::recorded::Sent;
use crate::{
    conn::{SessionKind, map_error},
    test_support::{OwnedSourceFixture, connect, metadata_plans},
};
use culprit_model::Result;
use std::collections::BTreeSet;

/// For each statement the parts that put rows aside, with the operators that do it, or `None` if the server shows no plan for
/// it.
pub async fn kept_rows(fixture: &OwnedSourceFixture, statements: &[Sent]) -> Result<Vec<Option<Vec<KeptRows>>>> {
    let login = fixture.connection_config(fixture.database(), "culprit-looks-at-plans");
    let mut client = connect(&login, SessionKind::User).await?;
    let mut kept = Vec::new();
    for sent in statements {
        let plans = metadata_plans(&mut client, &sent.sql, sent.parameters.clone()).await;
        kept.push(plans.map(|plans| plans.iter().map(|plan| KeptRows::of(plan)).filter(KeptRows::is_any).collect()));
    }
    client.close().await.map_err(map_error)?;
    Ok(kept)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptRows {
    /// How the part of the text begins.
    pub part: String,
    pub operators: BTreeSet<String>,
}

impl KeptRows {
    fn of(plan: &str) -> Self {
        let part = after(plan, "StatementText=\"").unwrap_or_default().chars().take(160).collect();
        let operators = plan.split(" PhysicalOp=\"").skip(1).filter_map(|rest| {
            let operator = rest.split('"').next().filter(|name| keeps(name))?;
            // The first view below it is where the rows come from.
            Some(format!("{operator} of {}", after(rest, " Table=\"").unwrap_or("nothing with a name")))
        });
        Self { part, operators: operators.collect() }
    }

    fn is_any(&self) -> bool {
        !self.operators.is_empty()
    }
}

fn after<'p>(plan: &'p str, name: &str) -> Option<&'p str> {
    plan.split_once(name)?.1.split('"').next()
}

fn keeps(operator: &str) -> bool {
    operator.contains("Spool") || operator.contains("Insert") || ["Sort", "Hash Match"].contains(&operator)
}

#[test]
fn an_operator_that_only_passes_rows_on_keeps_nothing() {
    let plan = r#"<StmtSimple StatementText="SELECT 1"><RelOp NodeId="0" PhysicalOp="Nested Loops"><RelOp PhysicalOp="Table Spool"/><Object Table="[SYSTASKS]"/><RelOp PhysicalOp="Top"/>"#;
    let kept = KeptRows { part: "SELECT 1".into(), operators: ["Table Spool of [SYSTASKS]".into()].into() };
    assert_eq!(KeptRows::of(plan), kept);
    assert!(!KeptRows::of(&plan.replace("Table Spool", "Top")).is_any());
}
