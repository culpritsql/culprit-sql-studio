use culprit_core::Engine;

pub(crate) fn postgres_qualified_index(schema: &str, name: &str) -> String {
    let d = Engine::Postgres.dialect();
    let q_name = d.quote(name);
    if schema.is_empty() || schema.eq_ignore_ascii_case("public") { q_name } else { d.qualified(&[schema, name]) }
}
