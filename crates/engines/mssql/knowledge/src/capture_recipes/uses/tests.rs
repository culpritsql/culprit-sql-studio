use super::*;
use crate::capture_recipes::{CaptureRead, DECLARED};
use crate::platform::{ENGINE_EDITION_AZURE_SQL_DATABASE, ENGINE_EDITION_ENTERPRISE, ENGINE_EDITION_MANAGED_INSTANCE};
use crate::reads::{self, Tried};
use Most::{AtMost, StatedNone, Unmeasured};
use culprit_protocol::measured_cost;
use std::collections::BTreeMap;

/// What `dev/measure_investigations.py` wrote down, for each release by its major version.
const MEASURED: &str = include_str!("../measured_cost.json");
/// From here on the check of the load calls the processor busy.
const HIGH_CPU_PERCENT: u32 = 70;
/// What the read that explains it may take of it each time.
const SMALL_CPU_MS: u32 = 50;
/// And once, when the server has no plan for its statements yet and makes them first.
const SMALL_FIRST_CPU_MS: u32 = 200;

mod shortages;

/// What was measured on one release of SQL Server.
#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Measured {
    reads: BTreeMap<String, Read>,
}

/// Every release with numbers, by its major version.
fn measured() -> BTreeMap<u32, Measured> {
    serde_json::from_str(MEASURED).unwrap()
}

/// Only numbers, and a reason where a statement was too slow. The row of a read that has no numbers says why.
#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Read {
    /// The fingerprint of the statements that were measured.
    statements: String,
    sizes: BTreeMap<String, Cost>,
    /// What it cost while the processor was busy, once for each load. Only for the read that goes out there.
    #[serde(default)]
    at_high_cpu: Vec<Busy>,
    /// Why its approval holds although one of its statements took longer than 500 ms.
    #[serde(default)]
    approved_above_500_ms: Option<String>,
}

impl Read {
    fn entry(&self) -> measured_cost::Entry<'_> {
        measured_cost::Entry {
            statements: &self.statements,
            answered: self.sizes.iter().map(|(size, cost)| (size.as_str(), cost.answered)).collect(),
        }
    }
}

#[derive(Clone, Copy, serde::Deserialize)]
struct Busy {
    server_cpu_percent: u32,
    first_cpu_ms: u32,
    /// The worst of all runs after the first.
    cpu_ms: u32,
}

/// Why these numbers don't let a read go out while the processor is busy.
fn too_dear(costs: &[Busy]) -> Vec<String> {
    let never = !costs.iter().any(|cost| cost.server_cpu_percent >= HIGH_CPU_PERCENT);
    let dear = costs.iter().filter(|cost| cost.cpu_ms > SMALL_CPU_MS || cost.first_cpu_ms > SMALL_FIRST_CPU_MS);
    let dear = dear.map(|cost| {
        let Busy { server_cpu_percent, first_cpu_ms, cpu_ms } = cost;
        format!("{cpu_ms} ms, and {first_cpu_ms} ms at first, at {server_cpu_percent} percent")
    });
    never.then(|| "never measured on a busy server".to_owned()).into_iter().chain(dear).collect()
}

/// The worst run of a read at one size of the server.
#[derive(Clone, Copy, serde::Deserialize)]
struct Cost {
    workers: u32,
    physical_reads: u32,
    cold_physical_reads: u32,
    cpu_ms: u32,
    log_bytes: u32,
    cold_log_bytes: u32,
    grant_kb: u32,
    /// A read that stops early costs less than one that answers.
    answered: bool,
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

/// Why nobody measured a read, as its row says it.
fn unmeasured(read: &CaptureRead) -> Option<&'static str> {
    match Tried::of(read).cost {
        reads::Cost::Unmeasured(reason)
        | reads::Cost::ApprovedUnmeasured(reason)
        | reads::Cost::UnmeasuredButWritesNoLog(reason) => Some(reason),
        reads::Cost::Measured(_) => None,
    }
}

/// What is wrong with a whole row.
fn wrong(id: &str, uses: Uses, statements: &str, unmeasured: Option<&str>, read: Option<&Read>) -> Vec<String> {
    let Some(read) = read else {
        return match unmeasured {
            None => vec![format!("{id} isn't in measured_cost.json")],
            Some(reason) if reason.trim().is_empty() => vec![format!("{id} doesn't say why nobody measured it")],
            Some(_) => numbers(id, uses, |_| None),
        };
    };
    if unmeasured.is_some() {
        return vec![format!("{id} says that nobody measured it, and measured_cost.json has its numbers")];
    }
    if let Some(fault) = measured_cost::fault(id, statements, Some(&read.entry())) {
        return vec![fault];
    }
    numbers(id, uses, |used| read.sizes.values().map(used).max())
}

/// What is wrong with the numbers of a row. `worst` finds the worst of all sizes, and `None` if nobody measured any.
fn numbers(id: &str, uses: Uses, worst: impl Fn(fn(&Cost) -> u32) -> Option<u32>) -> Vec<String> {
    let numbers = [
        ("workers", uses.workers, worst(|cost| cost.workers)),
        ("data reads", uses.data_reads, worst(|cost| cost.physical_reads.max(cost.cold_physical_reads))),
        ("log writes", uses.log_writes, worst(|cost| cost.log_bytes.max(cost.cold_log_bytes))),
        ("memory grants", uses.memory_grants, worst(|cost| cost.grant_kb)),
    ];
    let wrong = numbers.into_iter().filter_map(|(what, says, used)| Some((what, judged(says, used)?)));
    wrong.map(|(what, wrong)| format!("{id}, {what}: {wrong}")).collect()
}

/// What is wrong with the rows and all numbers. A row has the same limits on every release, so no number may be higher than
/// the row says, whatever release it comes from. A row that names a cost needs the numbers of one release at least. The others
/// have its limits until somebody measures them too.
fn wrong_anywhere<'a>(
    reads: impl IntoIterator<Item = &'a CaptureRead> + Clone,
    measured: &BTreeMap<u32, Measured>,
) -> Vec<String> {
    let is_measured = |read: &&CaptureRead| measured.values().any(|release| release.reads.contains_key(read.id));
    let nowhere = reads.clone().into_iter().filter(|read| read.advertised_on(ENGINE_EDITION_ENTERPRISE));
    let nowhere = nowhere.filter(|read| !is_measured(read));
    let nowhere = nowhere.flat_map(|read| wrong(read.id, read.uses, &read.fingerprint(), unmeasured(read), None));
    nowhere.chain(measured.iter().flat_map(|(major, one)| wrong_on(reads.clone(), *major, one))).collect()
}

/// What is wrong with the numbers of one release.
fn wrong_on<'a>(reads: impl IntoIterator<Item = &'a CaptureRead>, major: u32, measured: &Measured) -> Vec<String> {
    let mut unknown = measured.reads.clone();
    let mut faults = Vec::new();
    for read in reads {
        let own = unknown.remove(read.id);
        if own.is_some() {
            faults.extend(wrong(read.id, read.uses, &read.fingerprint(), unmeasured(read), own.as_ref()));
        }
        if let (Some(own), Some(_)) = (&own, read.uses.at_high_cpu) {
            faults.extend(too_dear(&own.at_high_cpu).into_iter().map(|dear| format!("{}: {dear}", read.id)));
        }
    }
    faults.extend(unknown.into_keys().map(|id| format!("{id} isn't declared")));
    faults.into_iter().map(|fault| format!("SQL Server {major}: {fault}")).collect()
}

#[test]
fn every_row_says_what_was_measured_and_nothing_else() {
    let measured = measured();
    assert!(!measured.is_empty());
    let wrong = wrong_anywhere(DECLARED.iter(), &measured);
    assert_eq!(wrong, [""; 0], "measure with dev/measure_investigations.py, or say Unmeasured");
}

#[test]
fn a_row_that_names_a_cost_needs_the_numbers_of_one_release_at_least() {
    let has_a_cost = |read: &&CaptureRead| unmeasured(read).is_none() && read.advertised_on(ENGINE_EDITION_ENTERPRISE);
    let missing: Vec<_> = DECLARED.iter().filter(has_a_cost).map(|read| read.id).collect();
    assert!(missing.contains(&"mssql.activity") && missing.contains(&"mssql.instance-activity"));
    let expected = missing.iter().map(|id| format!("{id} isn't in measured_cost.json"));
    assert_eq!(wrong_anywhere(DECLARED.iter(), &BTreeMap::new()), expected.collect::<Vec<_>>());

    let work = DECLARED.iter().find(|read| read.id == WORK).unwrap();
    let recorded = measured().remove(&16).and_then(|mut measured| measured.reads.remove(WORK)).unwrap();
    let recorded = Read { statements: work.fingerprint(), ..recorded };
    let of = |id: &str, read: &Read| Measured { reads: [(id.to_owned(), read.clone())].into() };
    let [without, with] = [Measured { reads: BTreeMap::new() }, of(WORK, &recorded)];
    assert_eq!(wrong_anywhere([work], &[(14, without), (15, with)].into()), [""; 0], "2017 has the limits of 2019");
    let calm = Read { at_high_cpu: vec![], ..recorded.clone() };
    let never = format!("SQL Server 15: {WORK}: never measured on a busy server");
    assert_eq!(wrong_on([work], 15, &of(WORK, &calm)), [never]);
    assert_eq!(wrong_on([], 15, &of("mssql.nobody", &recorded)), ["SQL Server 15: mssql.nobody isn't declared"]);
}

#[test]
fn every_number_says_where_and_when_it_was_measured() {
    let file: BTreeMap<String, serde_json::Value> = serde_json::from_str(MEASURED).unwrap();
    for (major, measured) in &file {
        assert_eq!(measured_cost::without_an_origin(measured), [""; 0], "{major}");
    }
}

/// A number under another release than its server's would say something about the wrong one.
#[test]
fn every_number_belongs_to_the_release_that_it_stands_under() {
    let file: BTreeMap<String, serde_json::Value> = serde_json::from_str(MEASURED).unwrap();
    for (major, measured) in &file {
        let mut servers = Vec::new();
        servers_in(measured, &mut servers);
        assert!(!servers.is_empty());
        for server in servers {
            assert_eq!(server.split('.').next(), Some(major.as_str()), "{server}");
        }
    }
}

fn servers_in<'a>(value: &'a serde_json::Value, servers: &mut Vec<&'a str>) {
    match value {
        serde_json::Value::Object(fields) => {
            servers.extend(fields.get("server").and_then(|server| server.as_str()));
            fields.values().for_each(|value| servers_in(value, servers));
        }
        serde_json::Value::Array(values) => values.iter().for_each(|value| servers_in(value, servers)),
        _ => {}
    }
}

#[test]
fn a_row_that_claims_less_than_was_measured_or_was_never_measured_is_named() {
    let small = Cost {
        workers: 1,
        physical_reads: 0,
        cold_physical_reads: 0,
        cpu_ms: 0,
        log_bytes: 0,
        cold_log_bytes: 0,
        grant_kb: 512,
        answered: true,
    };
    let large = Cost { grant_kb: 1_024, ..small };
    let sizes = [("small".to_owned(), small), ("large".to_owned(), large)];
    let read = |statements: &str| Read {
        statements: statements.into(),
        sizes: sizes.clone().into(),
        at_high_cpu: vec![],
        approved_above_500_ms: None,
    };
    let honest = Uses {
        workers: AtMost(1),
        data_reads: AtMost(0),
        log_writes: AtMost(0),
        memory_grants: AtMost(1_024),
        at_high_cpu: None,
        at_busy_disk: None,
    };
    let of = |uses, read: Option<&Read>| wrong("a", uses, "now", None, read);
    assert_eq!(of(honest, Some(&read("now"))), [""; 0]);
    let more = Uses { workers: AtMost(2), ..honest };
    assert_eq!(of(more, Some(&read("now"))), [""; 0], "to claim more lets nothing through");
    let less = Uses { memory_grants: AtMost(1_023), ..honest };
    assert_eq!(of(less, Some(&read("now"))), ["a, memory grants: says at most 1023 but used 1024"]);
    assert_eq!(of(Uses::UNMEASURED, Some(&read("now"))).len(), 4);
    assert_eq!(of(honest, Some(&read("before"))).len(), 1);
    assert_eq!(of(honest, None), ["a isn't in measured_cost.json"]);
    let stopped = [("small".to_owned(), small), ("large".to_owned(), Cost { answered: false, ..large })];
    let stopped = Read { sizes: stopped.into(), ..read("now") };
    assert_eq!(of(honest, Some(&stopped)), ["a gave no answer at large, so its numbers are no cost"]);
    let empty = Read { sizes: BTreeMap::new(), ..read("now") };
    assert_eq!(of(honest, Some(&empty)), ["a has no numbers"]);
    let nobody = |uses, reason, read: Option<&Read>| wrong("a", uses, "now", Some(reason), read);
    assert_eq!(nobody(Uses::UNMEASURED, "only on Azure", None), [""; 0]);
    assert_eq!(nobody(honest, "only on Azure", None).len(), 4);
    assert_eq!(nobody(Uses::UNMEASURED, " ", None).len(), 1);
    assert_eq!(nobody(Uses::UNMEASURED, "why", Some(&read("now"))).len(), 1);
}

#[test]
fn an_entry_without_a_measurement_is_refused() {
    let whole = serde_json::json!({"statements": "a", "sizes": {}});
    assert!(serde_json::from_value::<Read>(whole.clone()).is_ok());
    for (field, value) in [("statements", None), ("sizes", None), ("not_measured", Some("not measured yet"))] {
        let mut changed = whole.clone();
        let entry = changed.as_object_mut().unwrap();
        match value {
            Some(value) => entry.insert(field.into(), value.into()),
            None => entry.remove(field),
        };
        assert!(serde_json::from_value::<Read>(changed).is_err(), "{field}");
    }
}

#[test]
fn the_higher_storage_cost_wins_even_when_the_other_run_finds_every_page_in_memory() {
    let uses = Uses {
        workers: AtMost(1),
        data_reads: AtMost(36),
        log_writes: AtMost(242),
        memory_grants: AtMost(0),
        at_high_cpu: None,
        at_busy_disk: None,
    };
    let idle = Cost {
        workers: 1,
        physical_reads: 0,
        cold_physical_reads: 0,
        cpu_ms: 0,
        log_bytes: 0,
        cold_log_bytes: 0,
        grant_kb: 0,
        answered: true,
    };
    let compare = |cost| {
        let read = Read {
            statements: "plan".into(),
            sizes: [("small".into(), idle), ("large".into(), cost)].into(),
            at_high_cpu: vec![],
            approved_above_500_ms: None,
        };
        wrong("test", uses, "plan", None, Some(&read))
    };
    for measured in [
        Cost { physical_reads: 37, cold_log_bytes: 243, ..idle },
        Cost { cold_physical_reads: 37, log_bytes: 243, ..idle },
    ] {
        let failures = compare(measured);
        assert_eq!(failures.len(), 2);
        assert!(failures[0].contains("data reads"));
        assert!(failures[1].contains("log writes"));
    }
    assert!(compare(Cost { cold_physical_reads: 36, log_bytes: 242, ..idle }).is_empty());
}

#[test]
fn a_read_adds_to_whatever_it_uses_and_its_own_worker_doesnt_count() {
    const NOTHING: Uses = Uses {
        workers: AtMost(OWN_WORKER),
        data_reads: AtMost(0),
        log_writes: StatedNone { reason: "it only reads" },
        memory_grants: AtMost(0),
        at_high_cpu: None,
        at_busy_disk: None,
    };
    let nothing = ReadUse {
        workers: false,
        data_reads: false,
        log_writes: false,
        memory_grants: false,
        may_run_at_high_cpu: false,
    };
    assert_eq!(NOTHING.added(), nothing);
    assert_eq!(Uses { workers: AtMost(2), ..NOTHING }.added(), ReadUse { workers: true, ..nothing });
    assert_eq!(Uses { data_reads: AtMost(1), ..NOTHING }.added(), ReadUse { data_reads: true, ..nothing });
    let finds_the_cause = Uses { data_reads: AtMost(1), at_busy_disk: Some("it finds the cause"), ..NOTHING };
    assert_eq!(finds_the_cause.added(), nothing, "it goes out while others wait for the disk");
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
        let Uses { workers, data_reads, log_writes, memory_grants, at_high_cpu: _, at_busy_disk: _ } = read.uses;
        [workers, data_reads, log_writes, memory_grants].iter().any(|most| matches!(most, StatedNone { .. }))
    };
    let stated: Vec<_> = DECLARED.iter().filter(states).collect();
    assert_eq!(stated.iter().map(|read| read.id).collect::<Vec<_>>(), ["mssql.hyperscale-log-components"]);
    for read in stated {
        let uses = Uses { log_writes: Unmeasured, ..read.uses };
        assert_eq!(uses, Uses::UNMEASURED, "{} states only that it writes no log", read.id);
        for statement in read.statements() {
            assert!(only_reads(&statement), "{}: {statement}", read.id);
        }
    }
    assert!(!only_reads("DECLARE @held TABLE(id int); INSERT @held SELECT 1") && only_reads("SELECT updated FROM t"));
}

/// What one read may take of the processor, which is what these need most: the highest number of the measured releases. A
/// new measurement with a higher one needs a new decision.
const APPROVED_CPU_MS: [(&str, u32); 3] =
    [("mssql.agent-jobs", 610), ("mssql.native-failures", 600), ("mssql.system-health-deadlocks", 248)];

#[test]
fn a_read_takes_no_more_of_the_processor_than_somebody_approved() {
    let measured = measured();
    for (id, approved) in APPROVED_CPU_MS {
        let on_any = measured.values().filter_map(|release| release.reads.get(id));
        let most = on_any.flat_map(|read| read.sizes.values()).map(|cost| cost.cpu_ms).max().unwrap();
        assert!(most <= approved, "{id}: {most} ms, and somebody approved {approved}");
    }
}

/// The server decides how many workers a statement gets, unless the statement itself says so.
#[test]
fn a_row_with_one_worker_holds_each_of_its_statements_to_it() {
    let one = DECLARED.iter().filter(|read| read.uses.workers == AtMost(OWN_WORKER));
    let free = one.flat_map(|read| {
        let reads_rows = |statement: &String| statement.contains("FROM");
        let free = read.statements().into_iter().filter(reads_rows).filter(|sql| !sql.contains("MAXDOP 1"));
        free.map(|statement| format!("{}: {statement}", read.id))
    });
    assert_eq!(free.collect::<Vec<_>>(), [""; 0]);
}

const WORK: &str = "mssql.current-request-work";

/// The user decided this for one read, after its cost on a busy server was known. Nothing else passes a busy processor, and
/// [`wrong_on`] asks for that cost on every release.
#[test]
fn only_the_work_of_the_running_requests_is_asked_for_while_the_processor_is_busy() {
    let busy: Vec<_> = DECLARED.iter().filter(|read| read.uses.at_high_cpu.is_some()).collect();
    assert_eq!(busy.iter().map(|read| read.id).collect::<Vec<_>>(), [WORK]);
    for read in busy {
        assert!(!read.uses.at_high_cpu.unwrap().trim().is_empty());
        // The question asks for no load itself. If it ever does, its own check still stops it.
        assert!(read.uses.added().adds_to(culprit_model::LimitedResource::Cpu));
    }
}

/// So many pages are nothing for a disk, also for a busy one. More than that needs a new decision.
const FEW_PAGES: u32 = 100;

/// Whoever keeps the disk busy is found through the two polls. A poll that waits for the disk would see nobody. The other three say
/// which page the requests wait for, and who holds it or writes to it. One more is a new decision, and so is a higher number.
#[test]
fn only_five_reads_go_out_while_the_disk_is_busy_and_they_read_only_a_few_pages() {
    let goes_out = DECLARED.iter().filter(|read| read.uses.at_busy_disk.is_some()).collect::<Vec<_>>();
    let mut names = goes_out.iter().map(|read| read.id).collect::<Vec<_>>();
    names.sort_unstable();
    let five = [
        "mssql.activity",
        "mssql.focused-page-task-holders",
        "mssql.focused-page-wait-writers",
        "mssql.instance-activity",
        "mssql.page-wait-tasks",
    ];
    assert_eq!(names, five);
    for read in goes_out {
        assert!(!read.uses.at_busy_disk.unwrap().trim().is_empty());
        let AtMost(pages) = read.uses.data_reads else { panic!("nobody measured {}", read.id) };
        assert!((1..=FEW_PAGES).contains(&pages), "{} reads {pages} pages", read.id);
    }
}

#[test]
fn a_read_that_costs_too_much_each_time_or_at_first_doesnt_go_out_while_the_processor_is_busy() {
    let small = Busy { server_cpu_percent: 85, first_cpu_ms: 200, cpu_ms: 50 };
    assert_eq!(too_dear(&[small, Busy { server_cpu_percent: 69, ..small }]), [""; 0]);
    assert_eq!(too_dear(&[small, Busy { cpu_ms: 51, ..small }]), ["51 ms, and 200 ms at first, at 85 percent"]);
    assert_eq!(too_dear(&[small, Busy { first_cpu_ms: 201, ..small }]), ["50 ms, and 201 ms at first, at 85 percent"]);
    let calm = Busy { server_cpu_percent: 69, ..small };
    assert_eq!(too_dear(&[calm]), ["never measured on a busy server"]);
    assert_eq!(too_dear(&[]), ["never measured on a busy server"]);
}

/// A statement may take 500 ms in every run, also in those that are sent past the check of the load. One more read with a
/// slower one is a new decision. What makes its statement slow has to be what its check stops it for.
#[test]
fn only_the_missing_indexes_on_2025_are_approved_although_a_statement_took_longer_than_500_ms() {
    let measured = measured();
    let mut slow = Vec::new();
    for (major, release) in &measured {
        let approved = release.reads.iter().filter_map(|(id, read)| Some((id, read.approved_above_500_ms.as_ref()?)));
        slow.extend(approved.map(|(id, reason)| (*major, id.as_str(), reason.trim())));
    }
    let [(major, id, reason)] = slow[..] else { panic!("{slow:?}") };
    assert_eq!((major, id, reason.is_empty()), (17, "mssql.missing-indexes", false));
    let read = DECLARED.iter().find(|read| read.id == id).unwrap();
    assert!(read.uses.added().waits_for(culprit_model::LimitedResource::Cpu));
}

/// Nobody has to measure these on a server of our own, so the reason has to be true.
#[test]
fn only_azure_is_the_reason_exactly_where_no_other_server_answers() {
    let azure = [ENGINE_EDITION_AZURE_SQL_DATABASE, ENGINE_EDITION_MANAGED_INSTANCE];
    for read in DECLARED {
        let Some(reason) = unmeasured(read) else { continue };
        let only_azure = !read.editions.is_empty() && read.editions.iter().all(|edition| azure.contains(edition));
        assert_eq!(reason == reads::ONLY_AZURE, only_azure, "{} says: {reason}", read.id);
    }
}
