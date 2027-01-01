//! What Culprit asks while a server is short of something, for each resource that a limit measures.
//!
//! A question that makes the shortage worse is stopped by the same limit, and then nobody says what causes it.
use super::WORK;
use crate::{
    capture_recipes::{CaptureRead, DECLARED},
    platform::{ENGINE_EDITION_AZURE_SQL_DATABASE, ENGINE_EDITION_ENTERPRISE, INSTANCE_RESOURCE_EDITIONS},
    resources::{
        instance::pressure::instance_pressure_sql,
        reads::{admission::tests::loads_of_each_check, sql},
    },
};
use culprit_model::{
    LimitedResource::{self, Cpu, DataReads, LogWrites, MemoryGrants, ServerMemory, Workers},
    MeasuredLoad, SharedResourceKind,
};
use culprit_protocol::{RecipePurpose, recipes::RecipeSubject};
use std::collections::{BTreeMap, BTreeSet};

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

const SHORTAGES: [Shortage; 6] = [
    Shortage { resource: Cpu, says: "CPU", on_azure: By(&[WORK]), on_own_server: By(&[WORK]) },
    Shortage {
        resource: Workers,
        says: "Workers",
        on_azure: By(&["mssql.worker-starvation"]),
        on_own_server: By(&["mssql.worker-starvation"]),
    },
    Shortage {
        resource: DataReads,
        says: "Data reads",
        on_azure: Nobody { reason: "a cold read can need disk pages" },
        on_own_server: Nobody { reason: "a cold read can need disk pages" },
    },
    Shortage {
        resource: LogWrites,
        says: "Writes to the log",
        on_azure: By(&["mssql.blocking-statements", "mssql.hyperscale-log-components"]),
        on_own_server: By(&[WORK]),
    },
    Shortage {
        resource: MemoryGrants,
        says: "Memory grants",
        on_azure: NoLimit,
        on_own_server: By(&["mssql.focused-request-memory", "mssql.blocking"]),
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
                !read.purpose.serves(RecipePurpose::Investigation)
                    || !read.advertised_on(edition)
                    || read.uses.added().waits_for(shortage.resource)
            });
            stopped.map(|read| format!("{says} on {edition}: {} can't be asked", read.id)).collect()
        }
    }
}

#[test]
fn cold_costs_gate_data_reads_and_the_full_lock_and_worker_queries_also_wait_for_the_log() {
    let mut from_disk = BTreeMap::new();
    for (id, read) in super::measured().into_values().flat_map(|measured| measured.reads) {
        let of_this = read.sizes.values().any(|cost| cost.physical_reads.max(cost.cold_physical_reads) > 0);
        *from_disk.entry(id).or_insert(false) |= of_this;
    }
    for (id, from_disk) in from_disk {
        let uses = question(&id).uses;
        let waits = from_disk && uses.at_busy_disk.is_none();
        assert_eq!(uses.added().waits_for(DataReads), waits, "{id}");
    }
    // Whoever causes one of these shortages is found through these two, so they may not add to it.
    for id in ["mssql.activity", "mssql.instance-activity"] {
        let load = question(id).uses.added();
        assert!(
            [Workers, DataReads, LogWrites, MemoryGrants].iter().all(|resource| !load.waits_for(*resource)),
            "{id}"
        );
    }
    assert!(question("mssql.blocking").uses.added().waits_for(LogWrites));
    assert!(question("mssql.worker-starvation").uses.added().waits_for(LogWrites));
    assert!(!question("mssql.blocking-statements").uses.added().waits_for(LogWrites));
}

#[test]
fn statement_definitions_wait_for_data_reads_and_cpu() {
    let definitions = question("mssql.statement-definitions");
    assert!(definitions.builtin_safety);
    let load = definitions.uses.added();
    assert!(load.waits_for(DataReads));
    assert!(load.waits_for(Cpu));
}

/// Both were measured with one worker and with pages from the disk. Only the missing indexes also write to the log and ask
/// for query memory, so they wait for these and the triggers don't.
#[test]
fn the_triggers_go_on_without_query_memory_or_log_and_the_missing_indexes_wait_for_both() {
    let stop_it = |id: &str| {
        let load = question(id).uses.added();
        let every = [Cpu, ServerMemory, Workers, DataReads, LogWrites, MemoryGrants];
        every.into_iter().filter(|resource| load.waits_for(*resource)).collect::<Vec<_>>()
    };
    assert_eq!(stop_it("mssql.triggers"), [Cpu, ServerMemory, DataReads]);
    assert_eq!(stop_it("mssql.missing-indexes"), [Cpu, ServerMemory, DataReads, LogWrites, MemoryGrants]);
}

/// After a busy processor or an unknown load, a question that doesn't look itself waits until a regular read has found
/// room. So the standard settings need one that looks for each kind of subject.
#[test]
fn the_standard_settings_have_a_read_that_looks_at_each_load() {
    use RecipeSubject::{Database, Shared};
    let azure = [ENGINE_EDITION_AZURE_SQL_DATABASE].as_slice();
    for (subject, editions, check, one) in [
        (Database, azure, sql::DATABASE.latest(), "mssql.deadlock-history"),
        (Shared(SharedResourceKind::Pool), azure, sql::POOL.latest(), "mssql.pool-resource-history"),
        (Database, INSTANCE_RESOURCE_EDITIONS, instance_pressure_sql(), "mssql.query-history"),
        (
            Shared(SharedResourceKind::Instance),
            INSTANCE_RESOURCE_EDITIONS,
            instance_pressure_sql(),
            "mssql.system-health-deadlocks",
        ),
    ] {
        for edition in editions {
            let is_standard = |read: &&CaptureRead| {
                let is_regular = read.purpose.serves(RecipePurpose::Baseline) && read.builtin_safety;
                is_regular && read.subjects.contains(&subject) && read.advertised_on(*edition)
            };
            let looks = |read: &&CaptureRead| read.statements().contains(&check);
            let ids: Vec<_> = DECLARED.iter().filter(is_standard).filter(looks).map(|read| read.id).collect();
            assert!(
                ids.contains(&one),
                "{one} doesn't look at the load of {subject:?} on {edition}. Only these do: {ids:?}."
            );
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
