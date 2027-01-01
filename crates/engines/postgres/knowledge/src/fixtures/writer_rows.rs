//! Who writes to the tables of a subscription that has stopped.
use super::scripted::{AT, BACKEND, one_answer};
use crate::{
    family::scripted::{Answers, row},
    replication_errors::PostgresSubscriptionConflict as Conflict,
    subscription_writers::StoppedSubscription,
};
use culprit_protocol::{declared_reads::test_support::CUSTOMER_VALUE, text_query::Row};

/// When the server had counted the conflicts.
pub const COUNTED: &str = "2026-11-15T09:59:00Z";
/// A transaction that was open already then.
pub const BEGAN: &str = "2026-11-15T09:00:00.000000Z";

pub fn orders() -> StoppedSubscription {
    StoppedSubscription {
        id: "73".into(),
        name: "orders".into(),
        conflicts: vec![Conflict::InsertExists],
        counted_at: COUNTED.into(),
    }
}

/// The row about the subscription itself.
pub fn asked(name: Option<&str>) -> Row {
    row(&[("kind", Some("asked")), ("subscription", name), ("enabled", Some("true")), ("observed", Some(AT))])
}

pub fn recorded() -> Answers {
    let statement = format!("UPDATE orders SET note = '{CUSTOMER_VALUE}' WHERE id = 1");
    let bytes = statement.len().to_string();
    let writer = row(&[
        ("kind", Some("session")),
        ("pid", Some("91")),
        ("observed", Some(AT)),
        ("tables", Some("1")),
        ("names", Some("[\"public.orders\"]")),
        ("login", Some("batch")),
        ("application", Some("nightly-import")),
        ("host", Some("10.2.3.4")),
        ("started", Some(BACKEND)),
        ("began", Some(BEGAN)),
        ("statement", Some(&statement)),
        ("statement_bytes", Some(&bytes)),
        ("statement_cut", Some("false")),
    ]);
    Answers::default().to([crate::subscription_writers::query()], one_answer(&[asked(Some("orders")), writer]))
}
