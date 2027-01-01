//! What a lock's name can carry from the customer's data never leaves with a published incident.
use super::{incident, reference};
use culprit_model::{
    EngineId, NativeIdentity,
    derived_diagnosis::{DerivedPartKind, DerivedParticipantRole, DerivedWaitBasis},
    plan::deadlock::Deadlock,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_postgres_portable::plan::deadlocks::{DeadlockLogContext, parse_deadlock_details};
use culprit_protocol::{
    ActivityWaitOwner,
    blocking::Contended,
    derived_diagnosis::{
        DerivedClaim,
        participants::{
            DerivedActor, DerivedPartProof, DerivedParticipant, DerivedParticipants, DerivedSharedWait,
            DerivedWaitBlocker, DerivedWaitCount, DerivedWaitEdge, DerivedWaitResource, DerivedWhen, ResponsiblePart,
        },
    },
};

/// The key that the application chose, or the key of the row.
const PLANTED: &str = "47114711";
const AT: &str = "2026-10-11T11:00:00Z";

/// The incident of a report as it is written to the warehouse, the archive and every export.
fn published(deadlocks: Vec<Deadlock>, engine: &EngineId) -> String {
    let owner = culprit_portable_roster::builtin_roster().require(engine).unwrap();
    let explained = culprit_checks::deadlocks::incident::retained(deadlocks, owner, &reference("original")).unwrap();
    let mut row = incident();
    assert!(!explained.claims.is_empty());
    row.case.claims =
        explained.claims.into_iter().map(|(kind, said)| DerivedClaim { kind, text: said.into() }).collect();
    row.case.participants = explained.participants;
    assert!(!row.case.participants.edges.is_empty());
    row.redact_for_grammar(owner.grammar()).unwrap();
    assert!(row.case.participants.is_valid());
    let mut again = row.clone();
    again.redact_for_grammar(owner.grammar()).unwrap();
    assert_eq!(again, row);
    serde_json::to_string(&row).unwrap()
}

fn shows(published: &str, names: &[&str]) {
    assert!(!published.contains(PLANTED), "{published}");
    for name in names {
        assert!(published.contains(name), "{name}: {published}");
    }
}

#[test]
fn an_advisory_lock_of_postgresql_leaves_its_key_behind() {
    let detail = format!(
        "Process 539 waits for ExclusiveLock on advisory lock [16384,0,{PLANTED},1]; blocked by process 545.\n\
         Process 545 waits for ShareLock on transaction 838; blocked by process 539."
    );
    let context = DeadlockLogContext {
        reporter: Some("539"),
        statement: Some("SELECT pg_advisory_lock(47114711)"),
        context: Some(r#"while updating tuple (0,1) in relation "orders""#),
        logged_at: AT,
        at: Some(AT.into()),
    };
    let graph = parse_deadlock_details(&detail, context).unwrap();
    assert!(graph.resources[0].id.contains(PLANTED));
    shows(
        &published(vec![graph], &culprit_postgres_portable::ID),
        &["539", "545", "orders", "advisory", "ExclusiveLock"],
    );
}

/// One report of SQL Server. In each deadlock, the first session waits for an application lock and is rolled back.
fn report(deadlocks: &[[u32; 2]]) -> Deadlock {
    let [mut victims, mut processes, mut locks] = [const { String::new() }; 3];
    for [victim, other] in deadlocks {
        victims += &format!(r#"<victimProcess id="process{victim}"/>"#);
        processes += &format!(
            r#"
<process id="process{victim}" spid="{victim}" currentdbname="shop" loginname="shop_app" lockMode="X"><executionStack>
<frame procname="adhoc">EXEC sp_getapplock @Resource = 'account {PLANTED}', @LockMode = 'Exclusive'</frame></executionStack></process>
<process id="process{other}" spid="{other}" currentdbname="shop" loginname="shop_app" lockMode="U"><executionStack>
<frame procname="adhoc">UPDATE dbo.orders SET state = 1 WHERE id = {PLANTED}</frame></executionStack></process>"#
        );
        locks += &format!(
            r#"
<applicationlock hash="account {PLANTED}" dbid="5" id="APPLICATION: 5:0:[account {PLANTED}]:(8dc3a1f{victim})" mode="X">
<owner-list><owner id="process{other}" mode="X"/></owner-list><waiter-list><waiter id="process{victim}" mode="X"/></waiter-list></applicationlock>
<keylock objectname="shop.dbo.orders" indexname="by_state" id="lock{victim}" mode="X"><owner-list><owner id="process{victim}" mode="X"/></owner-list>
<waiter-list><waiter id="process{other}" mode="U"/></waiter-list></keylock>"#
        );
    }
    let xml = format!(
        "<deadlock><victim-list>{victims}</victim-list><process-list>{processes}</process-list>\
         <resource-list>{locks}</resource-list></deadlock>"
    );
    let mut graph = culprit_mssql_portable::plan::deadlocks::parse_deadlock_xml(&xml, "pasted").unwrap().remove(0);
    graph.at = Some(AT.into());
    assert!(graph.resources[0].id.contains(PLANTED));
    graph
}

const NAMES: [&str; 5] = ["shop.dbo.orders", "by_state", "shop_app", "applicationlock", "keylock"];

#[test]
fn an_application_lock_of_sql_server_leaves_its_name_behind() {
    let published = published(vec![report(&[[61, 62]])], &culprit_mssql_portable::ID);
    shows(&published, &["61", "62"]);
    shows(&published, &NAMES);
}

/// The incident then has sentences about each kind of deadlock, with an example.
#[test]
fn several_deadlocks_of_one_report_leave_the_names_of_their_locks_behind() {
    let deadlocks = culprit_mssql_portable::plan::deadlocks::separate(report(&[[61, 62], [63, 64]]));
    assert_eq!(deadlocks.len(), 2);
    let published = published(deadlocks, &culprit_mssql_portable::ID);
    shows(&published, &["61", "62", "63", "64", "check.deadlocks.incident.several"]);
    shows(&published, &NAMES);
}

#[test]
fn a_record_lock_of_innodb_leaves_the_key_of_its_row_behind() {
    let transaction = |number: u32, thread: u32, wanted: &str, held: &str| {
        let lock = |table: &str, waiting: &str| {
            format!(
                "RECORD LOCKS space id 6 page no 8 n bits 360 index by_code of table `shop`.`{table}` trx id {} \
                 lock_mode X locks rec but not gap{waiting}\nRecord lock, heap no 2 PHYSICAL RECORD: n_fields 2; compact \
                 format; info bits 0\n 0: len 8; hex 3437313134373131; asc {PLANTED};;\n\n",
                2320 + number
            )
        };
        format!(
            "*** ({number}) TRANSACTION:\nTRANSACTION {}, ACTIVE 1 sec starting index read\nMySQL thread id {thread}, OS \
             thread handle 1, query id 40650 web-1 app updating\nUPDATE {wanted} SET state = 1 WHERE code = \
             '{PLANTED}'\n\n*** ({number}) HOLDS THE LOCK(S):\n{}*** ({number}) WAITING FOR THIS LOCK TO BE GRANTED:\n{}",
            2320 + number,
            lock(held, ""),
            lock(wanted, " waiting")
        )
    };
    let status = format!(
        "LATEST DETECTED DEADLOCK\n{}{}*** WE ROLL BACK TRANSACTION (2)\n",
        transaction(1, 74, "customers", "orders"),
        transaction(2, 75, "orders", "customers")
    );
    let graph = culprit_mysql_portable::plan::deadlocks::parse_at(&status, Some(AT.into())).remove(0);
    shows(
        &published(vec![graph], &culprit_mysql_portable::ID),
        &["74", "75", "shop.orders", "shop.customers", "by_code"],
    );
}

fn edge(resource: DerivedWaitResource, name: &str, mode: &str) -> DerivedWaitEdge {
    DerivedWaitEdge {
        waiter: "75".into(),
        blocker: DerivedWaitBlocker::Participant { id: "61".into() },
        observed_at: AT.into(),
        wait_type: Some("LOCK".into()),
        mode: Some(mode.into()),
        held_mode: Some(mode.into()),
        resource: Some(resource),
        object: Some(name.into()),
        index: Some(name.into()),
        object_kind: None,
        being_changed: None,
        elapsed_ms: None,
        basis: DerivedWaitBasis::EngineReported,
        evidence: vec![reference("original")],
    }
}

fn page() -> ObservedWaitResource {
    ObservedWaitResource { kind: WaitResourceKind::MemoryPage, native: NativeIdentity::new("2:1:128") }
}

fn case(edges: impl IntoIterator<Item = DerivedWaitEdge>, object: &str, value: &str) -> DerivedParticipants {
    let mut case = DerivedParticipants::default();
    for (id, role) in [("61", DerivedParticipantRole::HeadBlocker), ("75", DerivedParticipantRole::Affected)] {
        let session = ActivityWaitOwner::Session { id: id.into(), generation: None };
        let mut entry = DerivedParticipant::new(Some(DerivedActor::WaitOwner(session)), DerivedWhen::look(AT), [role]);
        entry.evidence.push(reference("original"));
        case.add(entry).unwrap();
    }
    for edge in edges {
        case.connect(edge).unwrap();
    }
    case.share(DerivedSharedWait {
        observed_at: AT.into(),
        waited_for: Contended::Resource(page()),
        object: Some(object.into()),
        object_seen_at: None,
        object_kind: None,
        being_changed: None,
        by_type: vec![DerivedWaitCount { wait_type: "shared".into(), waiters: 2 }],
        longest_ms: None,
        evidence: vec![reference("original")],
    })
    .unwrap();
    let evidence = vec![reference("original")];
    let part = ResponsiblePart::new(DerivedPartKind::Setting, "limit", DerivedPartProof::EngineReported, evidence);
    case.blame(part.unwrap().on(object).unwrap().at(value).unwrap()).unwrap();
    case
}

#[test]
fn a_published_case_keeps_names_and_the_words_of_the_server() {
    let graph_lock = |lock: &str| DerivedWaitResource::GraphLock { lock: lock.into(), place: 2 };
    let lock = |lock: &str| DerivedWaitResource::Lock { lock: lock.into() };
    let named = [
        edge(DerivedWaitResource::Identified { resource: page() }, "shop.dbo.orders", "X"),
        edge(lock("KEY"), "by_state", "{WEAK_READ,WEAK_WRITE}"),
        edge(lock("RECORD"), "PRIMARY", "X,REC_NOT_GAP"),
        edge(graph_lock("keylock"), "shop.dbo.orders", "RangeS-U"),
    ];
    let planted = format!("O'Brien {PLANTED}");
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let shown = case(named.clone(), "shop.dbo.orders", "8");
        let mut kept = shown.clone();
        kept.redact_for_grammar(owner.grammar());
        assert_eq!(kept, shown);

        let edges = [lock(&planted), graph_lock(&planted)].map(|resource| edge(resource, &planted, &planted));
        let mut hidden = case(edges, &planted, &format!("host=db;password={PLANTED}"));
        hidden.redact_for_grammar(owner.grammar());
        let published = serde_json::to_string(&hidden).unwrap();
        assert!(!published.contains(PLANTED) && !published.contains("Brien"), "{published}");
        assert!(hidden.is_valid());
    }
}
