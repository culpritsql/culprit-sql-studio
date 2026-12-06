//! Bound input for checks with a retained Core entry.

use crate::SnapshotDraft as Snapshot;
#[cfg(test)]
use culprit_model::{DatabaseIdentity, EngineId, EngineRefusal, parse_utc_instant};
use culprit_model::{SectionProvenance, UtcInstant};

pub(crate) struct Bound<T> {
    origin: SectionProvenance,
    value: T,
}

impl<T> Bound<T> {
    /// Build only at the retained-snapshot adapter, after the source has been validated.
    pub(crate) fn from_snapshot(source: &Snapshot, value: T) -> culprit_model::Result<Self> {
        Ok(Self {
            origin: SectionProvenance {
                engine: source.server.engine.clone(),
                scan_id: Some(source.id.clone()),
                database: source.identity.clone(),
                taken_at: UtcInstant::parse(source.taken_at.as_str())?,
            },
            value,
        })
    }

    pub(crate) fn into_contribution(self) -> culprit_check_kit::Contributed<T> {
        culprit_check_kit::Contributed::new(self.origin, self.value)
    }
}

#[cfg(test)]
fn verify_origin(
    origin: &SectionProvenance,
    engine: &EngineId,
    scan_id: &str,
    database: Option<&DatabaseIdentity>,
    taken_at: &UtcInstant,
) -> culprit_model::Result<()> {
    if &origin.engine != engine
        || origin.scan_id.as_deref() != Some(scan_id)
        || origin.database.as_ref() != database
        || parse_utc_instant(origin.taken_at.as_str())? != parse_utc_instant(taken_at.as_str())?
    {
        return Err(EngineRefusal::InvalidSource.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{DatabaseIdentity, EngineId, EngineRefusal, SectionProvenance, UtcInstant, verify_origin};

    #[test]
    fn native_evidence_matches_the_entire_acquisition() {
        let engine = EngineId::from_static("fixture");
        let foreign = EngineId::from_static("another-fixture");
        let database = DatabaseIdentity::server(engine.clone(), "orders", "orders.example.test", 1234, None);
        let another = DatabaseIdentity::server(engine.clone(), "shop", "orders.example.test", 1234, None);
        let taken_at = UtcInstant::parse("2025-01-10T10:00:00.001Z").unwrap();
        let same_instant = UtcInstant::parse("2025-01-10T11:00:00.001+01:00").unwrap();
        let other_instant = UtcInstant::parse("2025-01-10T10:00:00.002Z").unwrap();
        let origin = SectionProvenance {
            engine: engine.clone(),
            scan_id: Some("one".into()),
            database: Some(database.clone()),
            taken_at,
        };
        assert!(verify_origin(&origin, &engine, "one", Some(&database), &same_instant).is_ok());
        for (engine, scan, database, time) in [
            (&foreign, "one", Some(&database), &same_instant),
            (&engine, "two", Some(&database), &same_instant),
            (&engine, "one", Some(&another), &same_instant),
            (&engine, "one", None, &same_instant),
            (&engine, "one", Some(&database), &other_instant),
        ] {
            let error = verify_origin(&origin, engine, scan, database, time).unwrap_err();
            assert_eq!(error.code, culprit_model::Error::from(EngineRefusal::InvalidSource).code);
        }
    }
}
