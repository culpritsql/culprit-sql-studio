use super::{fixtures, snapshot};
use crate::facts::mssql::bind_page_wait;
use culprit_model::Counter;
use culprit_mssql::{
    catalog::index_operations::MssqlIndexCounter,
    request_work::page_waits::{PageIndexOperationRelation, PageIndexOperations, PageWaitResolution},
};

#[test]
fn sharing_strips_private_catalog_qualifiers_for_linked_and_unlinked_points_without_mutating_capture() {
    let roster = culprit_portable_roster::builtin_roster();
    for linked in [true, false] {
        let mut original = super::demo_snapshot();
        let mut row = bind_page_wait(fixtures::with_index_operations());
        if !linked {
            row.target = None;
            row.resolution = PageWaitResolution::ChangedMetadata;
            let Some(PageIndexOperations::Observed { relation, .. }) = &mut row.index_operations else { panic!() };
            *relation = PageIndexOperationRelation::ChangedTarget;
        }
        let mut evidence = snapshot();
        evidence.observations = vec![row];
        super::attach_page_waits(&mut original, &mut evidence);
        let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &original)).unwrap();
        assert!(!serde_json::to_string(&shared).unwrap().contains("point-private-canary"));
        let shared = crate::facts::mssql::page_waits(&shared).unwrap();
        assert!(shared.is_valid(), "linked={linked}");
        let Some(PageIndexOperations::Observed { counters, object, .. }) = &shared.observations[0].index_operations
        else {
            panic!()
        };
        assert_eq!(counters.identity.object_id, 128);
        assert_eq!(object.as_ref().unwrap().id, "128");
        assert_eq!(counters.counter(MssqlIndexCounter::PageLatchWaitMs), Some(Counter::new(9_007_199_254_740_993)));
        assert_eq!(crate::facts::mssql::page_waits(&original).unwrap(), &evidence);
        assert!(serde_json::to_string(&evidence).unwrap().contains("point-private-canary"));
    }
}
