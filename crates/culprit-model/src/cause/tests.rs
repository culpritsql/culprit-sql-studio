use super::*;
use crate::{NativeIdentity, plan::deadlock::DeadlockPattern};

fn table(name: &str) -> CauseSubject {
    CauseSubject::Object { schema: "sales".into(), name: name.into(), part: None }
}

#[test]
fn a_subject_has_one_id_in_the_place_that_it_belongs_to() {
    let id = |scope, subject: &CauseSubject| SubjectId::of(scope, subject).unwrap();
    assert_eq!(id("pool-1", &table("orders")), id("pool-1", &table("orders")));
    assert_ne!(id("pool-1", &table("orders")), id("pool-2", &table("orders")));
    assert_ne!(id("pool-1", &table("orders")), id("pool-1", &table("order")));
    let part = CauseSubject::Object { schema: "sales".into(), name: "orders".into(), part: Some("by_day".into()) };
    assert_ne!(id("pool-1", &table("orders")), id("pool-1", &part));
    let [setting, application] =
        [CauseSubject::Setting { name: "a".into() }, CauseSubject::Application { name: "a".into() }];
    assert_ne!(id("pool-1", &setting), id("pool-1", &application));
}

#[test]
fn every_kind_of_subject_survives_being_saved_and_needs_a_name() {
    let id = StatementId::HashOnly { hash: "F1".into(), schema: None };
    let named = |name: &str| {
        vec![
            table(name),
            CauseSubject::Object { schema: "sales".into(), name: "orders".into(), part: Some(name.into()) },
            CauseSubject::Code { id: CodeIdentity::new(NativeIdentity::new(name)) },
            CauseSubject::Shared { resource: name.into() },
            CauseSubject::Limit { limit: name.into(), of: None },
            CauseSubject::Limit { limit: "file".into(), of: Some(name.into()) },
            CauseSubject::Setting { name: name.into() },
            CauseSubject::Application { name: name.into() },
            CauseSubject::Error { code: name.into(), statement: Some(id.clone()) },
        ]
    };
    assert!(named("").iter().all(|subject| !subject.is_valid()));
    let group = DeadlockGroup { pattern: DeadlockPattern::Cycle, objects: vec![] };
    let whole = [CauseSubject::Database, CauseSubject::Statement { id: id.clone() }, CauseSubject::Deadlock { group }];
    for subject in named("x").into_iter().chain(whole) {
        assert!(subject.is_valid());
        let saved = serde_json::to_string(&subject).unwrap();
        assert_eq!(serde_json::from_str::<CauseSubject>(&saved).unwrap(), subject);
    }
}
