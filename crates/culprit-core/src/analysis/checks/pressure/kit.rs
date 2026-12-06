//! Compose native facts at the report boundary; checks borrow only evidence from the selected scan.

use culprit_check_kit::{MetricEvidence, MetricValue, Scan};
use culprit_model::{EngineRefusal, MetricKey, Result, SectionProvenance, Unit, parse_utc_instant, workload::Workload};

pub(crate) struct ScanEvidence<T> {
    origin: SectionProvenance,
    payload: T,
}

impl<T> ScanEvidence<T> {
    /// The caller projects the origin from the capture that supplied this evidence.
    pub(crate) fn new(origin: SectionProvenance, payload: T) -> Self {
        Self { origin, payload }
    }

    pub(crate) fn open(&self, scan: &Scan<'_>) -> Result<&T> {
        let fields = scan.base().fields();
        verify_origin(&self.origin, &scan.engine().id(), &fields.id, fields.identity.as_ref(), &fields.taken_at)?;
        Ok(&self.payload)
    }
}

fn verify_origin(
    origin: &SectionProvenance,
    engine: &culprit_model::EngineId,
    scan_id: &str,
    database: Option<&culprit_model::DatabaseIdentity>,
    taken_at: &culprit_model::UtcInstant,
) -> Result<()> {
    if &origin.engine != engine
        || origin.scan_id.as_deref() != Some(scan_id)
        || origin.database.as_ref() != database
        || parse_utc_instant(origin.taken_at.as_str())? != parse_utc_instant(taken_at.as_str())?
    {
        return Err(EngineRefusal::InvalidSource.into());
    }
    Ok(())
}

pub(crate) fn number(key: &str, value: f64, unit: Unit) -> MetricEvidence {
    MetricEvidence {
        key: Some(MetricKey::parse(key).expect("a valid check metric key")),
        value: MetricValue::Number { value, unit },
    }
}

pub(crate) fn text(key: &str, value: String) -> MetricEvidence {
    MetricEvidence {
        key: Some(MetricKey::parse(key).expect("a valid check metric key")),
        value: MetricValue::Text(value),
    }
}

pub(crate) use culprit_check_kit::evidence::assesses_all_queries as assesses_all;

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
    use super::{
        EngineRefusal, MetricEvidence, MetricKey, MetricValue, Result, Scan, ScanEvidence, SectionProvenance, Unit,
        Workload, assesses_all, parse_utc_instant, verify_origin,
    };
    use culprit_model::{DatabaseIdentity, EngineId, UtcInstant};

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
