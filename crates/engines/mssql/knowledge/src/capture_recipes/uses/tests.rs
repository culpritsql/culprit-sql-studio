use super::*;
use crate::capture_recipes::{CaptureLimit, CaptureRead, DECLARED};
use Most::{AtMost, StatedNone, Unmeasured};
use culprit_protocol::{CollectionBudget, declared_read_fingerprint};
use std::collections::BTreeMap;

const MEASURED: &str = include_str!("../measured_cost.json");

#[derive(serde::Deserialize)]
struct Measured {
    reads: BTreeMap<String, Read>,
}

/// Either numbers or the reason why there are none.
#[derive(serde::Deserialize)]
struct Read {
    /// The fingerprint of the statements that were measured.
    statements: Option<String>,
    #[serde(default)]
    sizes: BTreeMap<String, Cost>,
    not_measured: Option<String>,
}

/// The worst run of a read at one size of the server.
#[derive(Clone, Copy, serde::Deserialize)]
struct Cost {
    workers: u32,
    physical_reads: u32,
    log_bytes: u32,
    grant_kb: u32,
}

/// Everything that the read can send, also to prove who owns it and to check the load.
fn statements(read: &CaptureRead) -> Vec<String> {
    let (CaptureLimit::Source(bound) | CaptureLimit::Inclusive(bound)) = read.limit;
    read.sql.templates(&bound(&CollectionBudget::upper_limits())).unwrap()
}

fn fingerprint(read: &CaptureRead) -> String {
    declared_read_fingerprint(&[], &[], statements(read).iter().map(String::as_str))
}

/// What is wrong with one number of a row.
fn judged(says: Most, measured: Option<u32>) -> Option<String> {
    match (says, measured) {
        (AtMost(most), Some(used)) if most < used => Some(format!("says at most {most} but used {used}")),
        (AtMost(_), None) => Some("says a number that nobody has measured".into()),
        (StatedNone { .. } | Unmeasured, Some(used)) => Some(format!("doesn't say that it used {used}")),
        (AtMost(_), Some(_)) | (StatedNone { .. } | Unmeasured, None) => None,
    }
}

/// What is wrong with a whole row.
fn wrong(id: &str, uses: Uses, statements: &str, read: Option<&Read>) -> Vec<String> {
    let Some(read) = read else { return vec![format!("{id} isn't in measured_cost.json")] };
    let has_numbers = !read.sizes.is_empty();
    if has_numbers == read.not_measured.as_deref().is_some_and(|reason| !reason.trim().is_empty()) {
        return vec![format!("{id} needs either numbers or the reason why there are none")];
    }
    if has_numbers && read.statements.as_deref() != Some(statements) {
        return vec![format!("{id} sends other statements than those that were measured. Its own are {statements}")];
    }
    let worst = |used: fn(&Cost) -> u32| read.sizes.values().map(used).max();
    let numbers = [
        ("workers", uses.workers, worst(|cost| cost.workers)),
        ("data reads", uses.data_reads, worst(|cost| cost.physical_reads)),
        ("log writes", uses.log_writes, worst(|cost| cost.log_bytes)),
        ("memory grants", uses.memory_grants, worst(|cost| cost.grant_kb)),
    ];
    let wrong = numbers.into_iter().filter_map(|(what, says, used)| Some((what, judged(says, used)?)));
    wrong.map(|(what, wrong)| format!("{id}, {what}: {wrong}")).collect()
}

#[test]
fn every_row_says_what_was_measured_and_nothing_else() {
    let measured: Measured = serde_json::from_str(MEASURED).unwrap();
    let rows = DECLARED.iter().flat_map(|read| {
        let recorded = measured.reads.get(read.id);
        wrong(read.id, read.uses, &fingerprint(read), recorded)
    });
    assert_eq!(rows.collect::<Vec<_>>(), [""; 0], "measure with dev/measure_investigations.py, or say Unmeasured");
    let unknown = measured.reads.keys().filter(|id| !DECLARED.iter().any(|read| read.id == *id));
    assert_eq!(unknown.collect::<Vec<_>>(), [""; 0], "numbers of reads that aren't declared");
}

#[test]
fn a_row_that_claims_less_than_was_measured_or_was_never_measured_is_named() {
    let small = Cost { workers: 1, physical_reads: 0, log_bytes: 0, grant_kb: 512 };
    let large = Cost { grant_kb: 1_024, ..small };
    let sizes = [("small".to_owned(), small), ("large".to_owned(), large)];
    let read = |statements: &str| Read {
        statements: Some(statements.into()),
        sizes: sizes.clone().into(),
        not_measured: None,
    };
    let honest =
        Uses { workers: AtMost(1), data_reads: AtMost(0), log_writes: AtMost(0), memory_grants: AtMost(1_024) };
    let of = |uses, read: Option<&Read>| wrong("a", uses, "now", read);
    assert_eq!(of(honest, Some(&read("now"))), [""; 0]);
    let more = Uses { workers: AtMost(2), ..honest };
    assert_eq!(of(more, Some(&read("now"))), [""; 0], "to claim more lets nothing through");
    let less = Uses { memory_grants: AtMost(1_023), ..honest };
    assert_eq!(of(less, Some(&read("now"))), ["a, memory grants: says at most 1023 but used 1024"]);
    assert_eq!(of(Uses::UNMEASURED, Some(&read("now"))).len(), 4);
    assert_eq!(of(honest, Some(&read("before"))).len(), 1);
    assert_eq!(of(honest, None), ["a isn't in measured_cost.json"]);
    let unmeasured = |reason: Option<&str>| Read {
        statements: None,
        sizes: BTreeMap::new(),
        not_measured: reason.map(str::to_owned),
    };
    assert_eq!(of(Uses::UNMEASURED, Some(&unmeasured(Some("only on Azure")))), [""; 0]);
    assert_eq!(of(honest, Some(&unmeasured(Some("only on Azure")))).len(), 4);
    assert_eq!(of(Uses::UNMEASURED, Some(&unmeasured(Some(" ")))).len(), 1);
    assert_eq!(of(Uses::UNMEASURED, Some(&unmeasured(None))).len(), 1);
    let both = Read { not_measured: Some("why".into()), ..read("now") };
    assert_eq!(of(honest, Some(&both)).len(), 1);
}

#[test]
fn a_read_adds_to_whatever_it_uses_and_its_own_worker_doesnt_count() {
    const NOTHING: Uses = Uses {
        workers: AtMost(OWN_WORKER),
        data_reads: AtMost(0),
        log_writes: StatedNone { reason: "it only reads" },
        memory_grants: AtMost(0),
    };
    let nothing = ReadUse { workers: false, data_reads: false, log_writes: false, memory_grants: false };
    assert_eq!(NOTHING.added(), nothing);
    assert_eq!(Uses { workers: AtMost(2), ..NOTHING }.added(), ReadUse { workers: true, ..nothing });
    assert_eq!(Uses { data_reads: AtMost(1), ..NOTHING }.added(), ReadUse { data_reads: true, ..nothing });
    assert_eq!(Uses { log_writes: AtMost(1), ..NOTHING }.added(), ReadUse { log_writes: true, ..nothing });
    assert_eq!(Uses { memory_grants: AtMost(1), ..NOTHING }.added(), ReadUse { memory_grants: true, ..nothing });
    assert_eq!(Uses::UNMEASURED.added(), ReadUse::EVERYTHING);
}

/// Whether nothing in this statement can write. `@held` is a table variable, which lives in tempdb.
fn only_reads(statement: &str) -> bool {
    const WRITES: [&str; 11] =
        ["INSERT", "UPDATE", "DELETE", "MERGE", "INTO", "CREATE", "ALTER", "DROP", "TRUNCATE", "EXEC", "EXECUTE"];
    let words = statement.split(|letter: char| !letter.is_ascii_alphanumeric() && letter != '_');
    !words.map(str::to_ascii_uppercase).any(|word| WRITES.contains(&word.as_str()))
}

/// Nobody can check such a claim against a server, so a new one needs a reason and the user's word.
#[test]
fn only_the_components_of_the_log_rate_state_a_use_that_nobody_can_measure() {
    let states = |read: &&CaptureRead| {
        let Uses { workers, data_reads, log_writes, memory_grants } = read.uses;
        [workers, data_reads, log_writes, memory_grants].iter().any(|most| matches!(most, StatedNone { .. }))
    };
    let stated: Vec<_> = DECLARED.iter().filter(states).collect();
    assert_eq!(stated.iter().map(|read| read.id).collect::<Vec<_>>(), ["mssql.hyperscale-log-components"]);
    for read in stated {
        let uses = Uses { log_writes: Unmeasured, ..read.uses };
        assert_eq!(uses, Uses::UNMEASURED, "{} states only that it writes no log", read.id);
        for statement in statements(read) {
            assert!(only_reads(&statement), "{}: {statement}", read.id);
        }
    }
    assert!(!only_reads("DECLARE @held TABLE(id int); INSERT @held SELECT 1") && only_reads("SELECT updated FROM t"));
}

/// The server decides how many workers a statement gets, unless the statement itself says so.
#[test]
fn a_row_with_one_worker_holds_each_of_its_statements_to_it() {
    let one = DECLARED.iter().filter(|read| read.uses.workers == AtMost(OWN_WORKER));
    let free = one.flat_map(|read| {
        let reads_rows = |statement: &String| statement.contains("FROM");
        let free = statements(read).into_iter().filter(reads_rows).filter(|sql| !sql.contains("MAXDOP 1"));
        free.map(|statement| format!("{}: {statement}", read.id))
    });
    assert_eq!(free.collect::<Vec<_>>(), [""; 0]);
}
