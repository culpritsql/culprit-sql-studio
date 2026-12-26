//! What Culprit asks while a server is short of something, for each resource that a limit measures.
//!
//! A question that makes the shortage worse is stopped by the same limit, and then nobody says what causes it.
use crate::{
    capture_recipes::{CaptureRead, DECLARED},
    platform::{ENGINE_EDITION_AZURE_SQL_DATABASE, ENGINE_EDITION_ENTERPRISE},
    resources::reads::admission::tests::loads_of_each_check,
};
use culprit_model::{
    LimitedResource::{self, Cpu, DataReads, LogWrites, MemoryGrants, ServerMemory, Workers},
    MeasuredLoad,
};
use culprit_protocol::RecipePurpose;
use std::collections::BTreeSet;

const DOCS: &str = include_str!("../../../../../../../../docs/collector.md");

enum Answer {
    /// These questions pass the limit.
    By(&'static [&'static str]),
    Nobody {
        reason: &'static str,
    },
    /// No limit there measures it.
    NoLimit,
}
use Answer::{By, NoLimit, Nobody};

struct Shortage {
    resource: LimitedResource,
    says: &'static str,
    on_azure: Answer,
    on_own_server: Answer,
}

const WORK: &str = "mssql.current-request-work";

const SHORTAGES: [Shortage; 6] = [
    Shortage { resource: Cpu, says: "CPU", on_azure: By(&[WORK]), on_own_server: By(&[WORK]) },
    Shortage {
        resource: Workers,
        says: "Workers",
        on_azure: By(&["mssql.worker-starvation"]),
        on_own_server: By(&["mssql.worker-starvation"]),
    },
    Shortage { resource: DataReads, says: "Data reads", on_azure: By(&[WORK]), on_own_server: By(&[WORK]) },
    Shortage {
        resource: LogWrites,
        says: "Writes to the log",
        on_azure: By(&["mssql.blocking", "mssql.hyperscale-log-components"]),
        on_own_server: By(&["mssql.blocking"]),
    },
    Shortage {
        resource: MemoryGrants,
        says: "Memory grants",
        on_azure: NoLimit,
        on_own_server: By(&["mssql.focused-request-memory"]),
    },
    Shortage {
        resource: ServerMemory,
        says: "Memory of the server",
        on_azure: NoLimit,
        on_own_server: Nobody { reason: "every read needs some of it" },
    },
];

fn question(id: &str) -> &'static CaptureRead {
    DECLARED.iter().find(|read| read.id == id).unwrap_or_else(|| panic!("{id} isn't declared"))
}

/// What is wrong with the answer for one place.
fn wrong(shortage: &Shortage, answer: &Answer, edition: i64, is_measured: bool) -> Vec<String> {
    let says = shortage.says;
    match answer {
        NoLimit if is_measured => vec![format!("{says} on {edition}: a limit measures it")],
        By(_) | Nobody { .. } if !is_measured => vec![format!("{says} on {edition}: no limit measures it")],
        NoLimit => vec![],
        Nobody { reason } => {
            reason.trim().is_empty().then(|| format!("{says} on {edition}: why?")).into_iter().collect()
        }
        By([]) => vec![format!("{says} on {edition}: nobody")],
        By(ids) => {
            let stopped = ids.iter().map(|id| question(id)).filter(|read| {
                read.purpose != RecipePurpose::Investigation
                    || !read.advertised_on(edition)
                    || read.uses.added().waits_for(shortage.resource)
            });
            stopped.map(|read| format!("{says} on {edition}: {} can't be asked", read.id)).collect()
        }
    }
}

#[tokio::test]
async fn each_resource_with_a_limit_has_a_question_that_passes_it() {
    let [database, pool, server] = loads_of_each_check().await;
    let measured = |loads: Vec<_>| loads.iter().map(|load: &MeasuredLoad| load.resource).collect::<BTreeSet<_>>();
    let (azure, server) = (measured(database), measured(server));
    assert_eq!(azure, measured(pool), "one table for both, so they measure the same");
    let rows = SHORTAGES.iter().map(|shortage| shortage.resource).collect::<BTreeSet<_>>();
    assert_eq!(rows, &azure | &server, "one row for each resource that a limit measures");
    let wrong = SHORTAGES.iter().flat_map(|shortage| {
        let on_azure = azure.contains(&shortage.resource);
        let on_server = server.contains(&shortage.resource);
        let azure = wrong(shortage, &shortage.on_azure, ENGINE_EDITION_AZURE_SQL_DATABASE, on_azure);
        azure.into_iter().chain(wrong(shortage, &shortage.on_own_server, ENGINE_EDITION_ENTERPRISE, on_server))
    });
    assert_eq!(wrong.collect::<Vec<_>>(), [""; 0]);
}

#[test]
fn the_documentation_shows_the_same_table() {
    let cell = |answer: &Answer| match answer {
        By(ids) => ids.iter().map(|id| format!("`{id}`")).collect::<Vec<_>>().join(", "),
        Nobody { reason } => format!("No question: {reason}"),
        NoLimit => "No limit".to_owned(),
    };
    let rows = SHORTAGES.iter().map(|shortage| {
        format!("| {} | {} | {} |\n", shortage.says, cell(&shortage.on_azure), cell(&shortage.on_own_server))
    });
    let table = ["| Short of | Azure SQL Database | A server of its own |\n|---|---|---|\n".to_owned()];
    let table = table.into_iter().chain(rows).collect::<String>();
    assert!(DOCS.contains(&table), "docs/collector.md needs this table:\n{table}");
}
