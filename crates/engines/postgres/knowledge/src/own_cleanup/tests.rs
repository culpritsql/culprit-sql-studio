use super::*;
use crate::retention::{CleanupHorizon, RetentionCoverage, RetentionObservation, read};
use culprit_model::{SourceId, SourceState, cleanup_report::CleanupReference};
use culprit_protocol::text_query::Row;

type Fact = PostgresFact<(), (), (), (), (), ()>;

fn slot(name: &str, distance: &str) -> RetentionObservation {
    let values = serde_json::json!({
        "native_id": name, "name": name, "native_scope": "server", "observed_at": "2026-11-13T08:00:00Z",
        "active": false, "data_xmin": "1234", "data_xmin_age": distance,
    });
    read::decode(&Row::from_fields([
        ("native_source".into(), Some(read::Kind::Slot.source().into())),
        ("native_values".into(), Some(values.to_string())),
    ]))
    .unwrap()
}

fn row(own: &Fact) -> CleanupRow<'_, Fact> {
    CleanupRow {
        reference: CleanupReference { source: "read".into(), observation_key: "row".into(), identity: None },
        own,
    }
}

#[test]
fn holders_say_together_how_far_cleanup_can_go() {
    let coverage = read::coverage(false);
    let sources: Vec<_> = coverage
        .native_sources
        .iter()
        .map(String::as_str)
        .chain([RetentionCoverage::SOURCE])
        .map(|name| SourceOutcome {
            source: SourceId::parse(name).unwrap(),
            state: if name == read::Kind::Slot.source() || name == RetentionCoverage::SOURCE {
                SourceState::Collected
            } else {
                SourceState::Empty
            },
            reason: None,
        })
        .collect();
    let holders = [slot("far", "900"), slot("near", "10")].map(|slot| Fact::Retention(Box::new(slot)));
    let coverage = Fact::RetentionCoverage(coverage);
    let explain = |rows: &[&Fact]| Fact::explain_cleanup(rows.iter().copied().map(row).collect(), &sources);
    let all = explain(&[&holders[0], &holders[1], &coverage]).unwrap();
    assert!(all.points.is_empty(), "a holder says little without the others");
    assert_eq!(all.retained.entries.len(), 2);
    let data = all.retained.boundaries.iter().find(|boundary| boundary.horizon == CleanupHorizon::Data).unwrap();
    assert!(data.complete);
    let [oldest] = data.oldest_observed.as_slice() else { panic!("{:?}", data.oldest_observed) };
    assert_eq!(oldest.identity.as_ref().unwrap().qualifiers["native_id"], "far");
    let alone = explain(&[&holders[0]]).unwrap();
    assert!(alone.retained.boundaries.is_empty() && alone.retained.coverage_unknown);
    assert!(explain(&[&coverage, &coverage]).is_err(), "one read has one coverage");
}

#[test]
fn a_row_about_something_else_has_no_place_in_the_report() {
    let other = Fact::ReadableSecondaryRecoveryScope;
    let holder = Fact::Retention(Box::new(slot("far", "900")));
    assert_eq!(holder.cleanup_finding("read"), Some(CleanupFinding::Holder));
    assert!(!holder.explains_an_incident(), "its incident brings the holder along");
    assert_eq!(other.cleanup_finding("read"), None);
    assert!(Fact::explain_cleanup(vec![row(&other)], &[]).is_err());
}
