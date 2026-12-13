#[test]
fn only_the_sql_server_profile_applies_to_the_native_counter_inventory() {
    let roster = culprit_portable_roster::builtin_roster();
    for engine in roster.engines() {
        assert_eq!(
            culprit_mssql::resources::performance::profile_for_owner(engine.spec()).is_some(),
            engine.id() == culprit_portable_roster::engine_ids::MSSQL
        );
    }
}

mod common;

mod detailed;

mod locks;
