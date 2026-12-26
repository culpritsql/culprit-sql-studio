//! The real guard of an approval around the real poll, on a scripted node.
use super::*;
use crate::focus_fixture::{AT, BACKEND, NODE, REQUEST, Reader, actor, foreign_dataset, metadata, row};
use culprit_model::{SharedResourceKind, error::SourceRefusal, plan::digest};
use culprit_pgwire::rows::Row;
use culprit_protocol::SourcePartition;
use culprit_provider_contract::SourceProfileAdmission;
use culprit_yugabyte_knowledge::reads::{activity::capture, approval::Approval, recipes::REGISTRATIONS};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

const STARTED: &str = "2026-11-14T00:00:00Z";

fn guarded() -> Vec<&'static str> {
    REGISTRATIONS.iter().filter(|read| read.is_guarded()).map(|read| read.id).collect()
}

#[test]
fn an_approval_is_that_of_its_own_read_and_of_no_changed_one() {
    let recipes = crate::recipes::declarations();
    let mut approved = vec![];
    for recipe in &recipes {
        let RecipeAdmission::BuiltinSafety(policy) = &recipe.admission else { continue };
        assert!(recipe.is_valid() && verify(policy).unwrap(), "{}", recipe.id);
        assert_eq!(approved_releases(policy).unwrap(), recipes::approved(&recipe.id));
        for fault in ["template", "component", "budget", "selector", "version", "recipe"] {
            let mut changed = policy.as_ref().clone();
            match fault {
                "template" => changed.templates_sha256 = digest(b"not-the-reader"),
                "component" => changed.component.version.as_mut().unwrap().push_str("-foreign"),
                "budget" => changed.budget.max_queries += 1,
                "selector" => {
                    let foreign = foreign_dataset("mssql", "page-wait-targets");
                    changed.selector = RecipeSelector::Collection(TelemetryCollection::Snapshot(foreign));
                }
                "version" => changed.version += 1,
                _ => changed.recipe_id = "yugabyte.operational".into(),
            }
            assert!(!verify(&changed).unwrap() && approved_releases(&changed).is_err(), "{} {fault}", recipe.id);
        }
        approved.push(recipe.id.as_str());
    }
    assert_eq!(approved, guarded());
    assert_eq!(crate::recipes::profile_selectors().len(), approved.len(), "the schedule asks for each of them");
}

/// What the node says about itself and about our session there.
fn server(version: &str, name: &str, started: &str) -> Row {
    let version = format!("PostgreSQL 15.12-YB-{version}");
    let known = metadata(started);
    let asked = ["compatibility", "database", "oid", "now", "started", "role_oid", "all_stats"];
    let value = |name| culprit_protocol::NativeRow::value(&known, name).flatten();
    let mut fields = asked.map(|name| (name, value(name))).to_vec();
    fields.extend([("version", Some(version.as_str())), ("node", Some(name)), ("backend", Some("99"))]);
    row(&fields)
}

struct Poll {
    reader: Reader,
    request: CollectionRequest,
    admission: SourceProfileAdmission,
    active: Arc<AtomicBool>,
}

fn poll(before: Row, after: Row) -> Poll {
    let recipe = crate::recipes::declarations().into_iter().find(|recipe| recipe.id == "yugabyte.activity").unwrap();
    let RecipeAdmission::BuiltinSafety(policy) = recipe.admission else { panic!("the poll has no approval") };
    let request = CollectionRequest {
        subject: culprit_protocol::CollectionSubject::Database,
        selection: CollectionSelection::plain_activity(),
        budget: recipe.budget,
    };
    let active = Arc::new(AtomicBool::new(true));
    let flag = active.clone();
    let admission =
        SourceProfileAdmission::for_builtin(digest(b"saved route"), *policy, None, request.budget.clone(), move || {
            flag.load(Ordering::Acquire)
        })
        .unwrap();
    let replies = [Ok(vec![before]), Ok(vec![actor(BACKEND, REQUEST)]), Ok(vec![after])].into();
    Poll { reader: Reader { replies, generation: Some(1), ..Default::default() }, request, admission, active }
}

impl Poll {
    async fn run(&mut self) -> Result<culprit_yugabyte_knowledge::reads::activity::Polled> {
        let guard = self.admission.open_guard(&self.request)?;
        let releases = approved_releases(self.admission.builtin_policy().unwrap())?;
        let approval = Approval { guard: Some(&guard), releases: Some(releases) };
        capture(&mut self.reader, "fixture.invalid", 9, &self.request.budget, approval).await
    }
}

#[tokio::test]
async fn an_approved_poll_names_its_node_and_says_that_nobody_knows_whether_it_may_be_written_to() {
    let node_now = || server("2026.1.2.0-b0", NODE, STARTED);
    let mut poll = poll(node_now(), node_now());
    let polled = poll.run().await.unwrap();
    let context = &polled.frame.context;
    let SourcePartition::InstanceLocal { member: Some(member), epoch } = &context.partition else { panic!() };
    assert_eq!((member.kind, &member.engine), (SharedResourceKind::Node, &culprit_yugabyte_portable::ID));
    assert_eq!(member.native.id, NODE);
    assert_eq!(epoch, &polled.frame.snapshot.epoch);
    assert_eq!((context.database_writable, polled.frame.snapshot.database_writable), (None, None));
    assert_eq!((context.observed_from.as_str(), context.observed_until.as_str()), (AT, AT));
    assert_eq!(polled.frame.rows.len(), 1);
    assert_eq!(poll.reader.calls.len(), 3);
}

/// Behind one address there may be another node, or another cluster, the next moment. Nothing of it is saved as this one.
#[tokio::test]
async fn nothing_is_kept_if_the_node_is_not_the_same_one_to_the_end() {
    let other = "fedcba9876543210fedcba9876543210";
    let release = "2026.1.2.0-b0";
    for after in [
        server(release, other, STARTED),
        server(release, NODE, "2026-11-15T09:59:00Z"),
        server("2026.1.3.0-b0", NODE, STARTED),
    ] {
        let error = poll(server(release, NODE, STARTED), after).run().await.err().expect("another server");
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    }
}

#[tokio::test]
async fn a_node_that_cannot_be_told_from_another_one_is_not_asked_for_its_sessions() {
    let nobody = "00000000000000000000000000000000";
    let unnamed = || server("2026.1.2.0-b0", nobody, STARTED);
    let mut unnamed = poll(unnamed(), unnamed());
    let error = unnamed.run().await.err().expect("a node without a name");
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(unnamed.reader.calls.len(), 1);

    let old = || server("2025.2.0.0-b0", NODE, STARTED);
    let mut old = poll(old(), old());
    let error = old.run().await.err().expect("a release that nobody measured");
    let expected = SourceRefusal::unapproved_release("YugabyteDB 2025.2", &["YugabyteDB 2026.1"]);
    assert_eq!(error.diagnostic().unwrap().refusal, Some(expected));
    assert_eq!(old.reader.calls.len(), 1);

    let named = || server("2026.1.2.0-b0", NODE, STARTED);
    let mut retired = poll(named(), named());
    retired.active.store(false, Ordering::Release);
    assert!(retired.run().await.is_err());
    assert!(retired.reader.calls.is_empty(), "nothing is asked without an approval");
}
