//! One collector can watch a server and also its databases. The polls of both share the troubles among them by the rule in
//! `culprit_checks::blocking`. A report names no database, so there the rule only works for the trouble of a whole server.
//! That's enough as long as no trouble of a database has a report of both.
use super::*;
use culprit_check_kit::{
    incident_limit::{DeclaredTrouble, RepeatedFailure, Trouble as _},
    test_support::saved_cases,
};
use culprit_checks::{deadlocks, work_share::incident::HourIncident};
use culprit_core::telemetry::{DiagnosticOriginalCondition, DiagnosticSignal, EngineSignal, ProviderIncident};
use culprit_portable_roster::engine_ids::{CLICKHOUSE, MSSQL, MYSQL, POSTGRES, YUGABYTE};
use culprit_protocol::diagnostic_revision::TroubleOf;

const ONE_OF_THEM_HAS_IT: &str =
    "An Azure database has an event session of its own, and only on other servers the whole server has one.";

/// The troubles of a database that a report of both can open, and why there are never two incidents all the same.
const NEVER_BOTH: &[(EngineId, &str, &str)] = &[
    (MSSQL, "Deadlock", ONE_OF_THEM_HAS_IT),
    (MSSQL, "ExtendedEvent", ONE_OF_THEM_HAS_IT),
    (MSSQL, "LoggedFailure", ONE_OF_THEM_HAS_IT),
];

/// The kinds that only this engine has. Its own package keeps an example of each.
fn own(engine: &EngineId) -> Vec<DeclaredTrouble> {
    macro_rules! examples {
        ($($file:literal as $read:expr),*) => {
            [$(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../engines/", $file)).lines().map($read).collect()),*]
                .into_iter()
                .flat_map(|all: Vec<DeclaredTrouble>| all)
                .collect()
        };
    }
    let recorded = |condition| {
        let native_key = culprit_protocol::NativeRecordIdentity::Runtime(NativeIdentity::new("its row"));
        DiagnosticSignal::OriginalObservation { condition, native_key }.declared()
    };
    let signal = |line| DiagnosticSignal::Engine(serde_json::from_str::<EngineSignal>(line).unwrap()).declared();
    let condition = |line| recorded(serde_json::from_value(saved_cases(line).next().unwrap()).unwrap());
    let incident = |line| {
        let incident = ProviderIncident::Engine(serde_json::from_str(line).unwrap());
        recorded(DiagnosticOriginalCondition::Provider { incident })
    };
    match engine {
        engine if *engine == MSSQL => examples!(
            "mssql/knowledge/src/diagnostic_signal/saved.jsonl" as signal,
            "mssql/knowledge/src/diagnostic_signal/original/saved.jsonl" as condition,
            "mssql/knowledge/src/diagnostic_incident/saved.jsonl" as incident
        ),
        engine if *engine == POSTGRES => examples!(
            "postgres/knowledge/src/diagnostic_signal/saved.jsonl" as signal,
            "postgres/knowledge/src/diagnostic_incident/saved.jsonl" as incident
        ),
        engine if *engine == MYSQL => examples!("mysql/knowledge/src/diagnostic_incident/saved.jsonl" as incident),
        engine if *engine == YUGABYTE => {
            examples!("yugabyte/knowledge/src/diagnostic_incident/saved.jsonl" as incident)
        }
        engine if *engine == CLICKHOUSE => {
            examples!("clickhouse/knowledge/src/own_conditions/saved.jsonl" as condition)
        }
        _ => vec![],
    }
}

/// Every kind that a report can open.
fn declared(engine: &EngineId) -> BTreeMap<&'static str, DeclaredTrouble> {
    let hours = HourIncident::all().map(|kind| kind.declared().trouble());
    let shared = [deadlocks::incident::INCIDENT.trouble(), RepeatedFailure::INCIDENT.trouble()];
    hours.chain(shared).chain(own(engine)).map(|trouble| (trouble.trigger.name(), trouble)).collect()
}

/// Those of these kinds that a report of a database can open, and one of its server too.
fn opened_at_both(is_one: impl Fn(&DeclaredTrouble) -> bool) -> BTreeSet<(EngineId, &'static str)> {
    let mut both = BTreeSet::new();
    for owner in culprit_portable_roster::builtin_roster().engines() {
        let Ok(registration) = crate::registry::registration(owner.id()) else { continue };
        let declared = declared(&owner.id());
        let mut targets = BTreeMap::<_, BTreeSet<_>>::new();
        for (read, kinds) in registration.questions().opening_reads() {
            let recipe = registration.telemetry_recipes().iter().find(|recipe| recipe.id == read).unwrap();
            let is_poll = recipe.selector == RecipeSelector::Collection(TelemetryCollection::Activity);
            // A question is about an incident that is open, and only one of the two has that one.
            if is_poll || recipe.purpose != RecipePurpose::Baseline {
                continue;
            }
            for kind in kinds {
                let trouble = declared.get(kind).unwrap_or_else(|| panic!("nobody declares {kind} of {read}"));
                if is_one(trouble) {
                    let scheduled =
                        recipe.subjects.iter().filter(|subject| **subject != RecipeSubject::DatabaseWhenAsked);
                    let of = scheduled.map(|subject| subject.is_database());
                    targets.entry(kind).or_default().extend(of);
                }
            }
        }
        both.extend(targets.into_iter().filter(|(_, of)| of.len() == 2).map(|(kind, _)| (owner.id(), kind)));
    }
    both
}

#[test]
fn no_trouble_of_a_database_has_a_report_of_its_server_too() {
    let known = NEVER_BOTH.iter().map(|(engine, kind, _)| (engine.clone(), *kind)).collect();
    let both = opened_at_both(|trouble| trouble.of == TroubleOf::Database);
    assert_eq!(both, known, "a database and its server would both open an incident about these");
}

/// The incident of a database about a shortage goes on in the one of its server. A moment is over at once, so it can't go
/// on anywhere, and both incidents would stay.
#[test]
fn no_database_reads_what_its_server_recorded_once() {
    let both = opened_at_both(|trouble| trouble.of == TroubleOf::Server && trouble.over.is_moment());
    assert_eq!(both, BTreeSet::new(), "a database and its server would both open an incident about these");
}
