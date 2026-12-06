//! Portable statement filtering helper shared by pressure/waits views.

use culprit_model::workload::Workload;

#[cfg(test)]
fn verify_origin(
    origin: &culprit_model::SectionProvenance,
    engine: &culprit_model::EngineId,
    scan_id: &str,
    database: Option<&culprit_model::DatabaseIdentity>,
    taken_at: &culprit_model::UtcInstant,
) -> culprit_model::Result<()> {
    if &origin.engine != engine
        || origin.scan_id.as_deref() != Some(scan_id)
        || origin.database.as_ref() != database
        || culprit_model::parse_utc_instant(origin.taken_at.as_str())?
            != culprit_model::parse_utc_instant(taken_at.as_str())?
    {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    Ok(())
}

/// Application statements in the selected workload, filtered with the admitted grammar.
pub(crate) fn app_queries(
    workload: &Workload,
    engine: culprit_model::Engine,
) -> impl Iterator<Item = &culprit_model::workload::QueryStat> {
    let monitoring_relations = engine.spec().unqualified_monitoring_relations();
    workload.queries.iter().filter(move |query| {
        let text = &query.text;
        !crate::analysis::support::is_monitoring_text(text)
            && !(!monitoring_relations.is_empty()
                && !text.contains('"')
                && text.to_ascii_lowercase().contains("pg_")
                && crate::sql::tables_in_for_grammar(text, engine.grammar())
                    .iter()
                    .any(|table| monitoring_relations.contains(&table.as_str())))
    })
}

#[cfg(test)]
mod tests {
    use super::verify_origin;
    use culprit_model::{DatabaseIdentity, EngineId, SectionProvenance, UtcInstant};

    #[test]
    fn native_evidence_must_match_the_scan_id_database_engine_and_instant() {
        let engine = EngineId::from_static("postgres");
        let database = DatabaseIdentity::server(engine.clone(), "orders", "db.example", 5432, None);
        let at = UtcInstant::parse("2026-02-01T22:00:00Z").unwrap();
        let other_instant = UtcInstant::parse("2026-02-01T22:00:01Z").unwrap();
        let origin = SectionProvenance {
            engine: engine.clone(),
            scan_id: Some("first".into()),
            database: Some(database.clone()),
            taken_at: UtcInstant::parse("2026-02-02T00:00:00+02:00").unwrap(),
        };

        assert!(verify_origin(&origin, &engine, "first", Some(&database), &at).is_ok());
        let other_engine = EngineId::from_static("mysql");
        let other_database = DatabaseIdentity { database: "billing".into(), ..database.clone() };
        for (engine, id, database, at) in [
            (&other_engine, "first", Some(&database), &at),
            (&engine, "second", Some(&database), &at),
            (&engine, "first", Some(&other_database), &at),
            (&engine, "first", None, &at),
            (&engine, "first", Some(&database), &other_instant),
        ] {
            assert!(verify_origin(&origin, engine, id, database, at).is_err());
        }
    }
}
