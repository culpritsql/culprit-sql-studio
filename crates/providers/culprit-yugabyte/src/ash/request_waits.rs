//! Correlate sampled RPC and storage-layer tasks only within the same originating request and node.
use culprit_core::telemetry::{YsqlStorageOperation, YsqlStorageRequest, YsqlStorageWaitEvidence};
use culprit_yugabyte_knowledge::docdb::ActivityRow;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(super) struct RequestWaits {
    requests: BTreeMap<(String, String), RequestSamples>,
}

#[derive(Default)]
struct RequestSamples {
    operations: BTreeMap<YsqlStorageOperation, BTreeSet<String>>,
    conflicts: BTreeSet<String>,
}

impl RequestWaits {
    pub fn observe(&mut self, query: &str, row: &ActivityRow) {
        let kind = row.kind.as_deref().unwrap_or_default();
        let component = row.component.as_str();
        let event = row.event.as_str();
        let operation = YsqlStorageOperation::from_sample(component, kind, event);
        let conflict = (component, kind, event) == ("TServer", "Lock", "ConflictResolution_WaitOnConflictingTxns");
        if operation.is_none() && !conflict {
            return;
        }
        let Some(request) = &row.root_request else { return };
        if row.origin_node.as_ref() != Some(&row.node) {
            return;
        }
        let at = row.at.as_str();
        let samples = self.requests.entry((query.into(), request.clone())).or_default();
        match operation {
            Some(operation) => samples.operations.entry(operation).or_default().insert(at.into()),
            None => samples.conflicts.insert(at.into()),
        };
    }

    pub fn observations(
        self,
        node: &str,
        database_oid: u32,
        from: &str,
        until: &str,
    ) -> Vec<culprit_core::Observation> {
        let mut records = vec![];
        for ((query_id, request_id), samples) in self.requests {
            for (operation, times) in samples.operations {
                let request = YsqlStorageRequest {
                    node: node.into(),
                    database_oid,
                    query_id: query_id.clone(),
                    request_id: request_id.clone(),
                    operation,
                };
                // Record exactly which three instants corroborate a conflict. A coincident sample from a
                // different request, or parallel tasks at one instant, cannot strengthen the explanation.
                let evidence = |times, transaction_conflict| {
                    YsqlStorageWaitEvidence { request: request.clone(), samples: times, transaction_conflict }
                        .observation(from, until)
                };
                let confirmed = witness(times.intersection(&samples.conflicts)).and_then(|ticks| evidence(ticks, true));
                if let Some(point) =
                    confirmed.or_else(|| witness(times.iter()).and_then(|ticks| evidence(ticks, false)))
                {
                    records.push(point);
                }
            }
        }
        records
    }
}

fn witness<'a>(mut times: impl Iterator<Item = &'a String>) -> Option<[String; 3]> {
    Some([times.next()?.clone(), times.next()?.clone(), times.last()?.clone()])
}

#[cfg(test)]
mod tests {
    use super::*;

    const NODE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const ROOT: &str = "12345678-1111-2222-3333-444444444444";
    const OTHER: &str = "77777777-1111-2222-3333-444444444444";
    const TICKS: [&str; 3] = ["2026-11-28T12:00:01Z", "2026-11-28T12:00:04Z", "2026-11-28T12:00:07Z"];

    fn sample(waits: &mut RequestWaits, root: &str, query: &str, origin: &str, at: &str, conflict: bool) {
        let (component, kind, event) = if conflict {
            ("TServer", "Lock", "ConflictResolution_WaitOnConflictingTxns")
        } else {
            ("YSQL", "RPCWait", "TableWrite")
        };
        let row = ActivityRow {
            at: culprit_model::UtcInstant::parse(at).unwrap(),
            query: Some(query.parse().unwrap()),
            node: culprit_yugabyte_knowledge::docdb::NodeId::parse(NODE).unwrap(),
            component: component.into(),
            kind: Some(kind.into()),
            event: event.into(),
            weight: 1.0,
            root_request: Some(root.into()),
            origin_node: Some(culprit_yugabyte_knowledge::docdb::NodeId::parse(origin).unwrap()),
        };
        waits.observe(query, &row);
    }

    #[test]
    fn only_distinct_instants_from_the_same_native_request_and_node_explain_a_sampled_storage_wait() {
        for (root, query, origin, times, expected) in [
            (ROOT, "-42", NODE, TICKS, true),
            (OTHER, "-42", NODE, TICKS, false),
            (ROOT, "-41", NODE, TICKS, false),
            (ROOT, "-42", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", TICKS, false),
            (ROOT, "-42", NODE, [TICKS[0]; 3], false),
        ] {
            let mut waits = RequestWaits::default();
            for at in TICKS {
                sample(&mut waits, ROOT, "-42", NODE, at, false);
            }
            for at in times {
                sample(&mut waits, root, query, origin, at, true);
            }
            let rows = waits.observations(NODE, 1, "2026-11-28T12:00:00Z", "2026-11-28T12:01:00Z");
            let [row] = &rows[..] else { panic!("expected one qualified request") };
            let culprit_core::ObservationBody::CounterSet(point) = &row.body else { panic!() };
            assert_eq!(point.properties.contains_key("coincident-tserver-event"), expected);
        }
        let mut waits = RequestWaits::default();
        for _ in 0..12 {
            sample(&mut waits, ROOT, "-42", NODE, TICKS[0], false);
        }
        assert!(waits.observations(NODE, 1, "2026-11-28T12:00:00Z", "2026-11-28T12:01:00Z").is_empty());
    }
}
