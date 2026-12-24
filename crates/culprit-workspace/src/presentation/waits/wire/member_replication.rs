//! Bounded compact output omits native identities and authenticated receipt internals.
use culprit_check_kit::replication::{MemberReportSurface, MemberReportView};
use culprit_model::disclosure::SqlDisclosure;
use culprit_model::hide_secrets;
use culprit_model::replication::ReplicationField;
use serde_json::{Value, json};

use crate::presentation::mask::{is_exact_measurement, is_timestamp, mask_source_outcome};

/// A field with one of these words in its key names something, also where its text is an error.
const NAMING_KEYS: [&str; 16] = [
    "file",
    "path",
    "host",
    "endpoint",
    "address",
    "server",
    "database",
    "user",
    "login",
    "slot",
    "channel",
    "member",
    "replica",
    "group_name",
    "cluster_name",
    "node_name",
];

pub(super) fn mask_replication_field(field: &ReplicationField, policy: SqlDisclosure) -> ReplicationField {
    if policy.allows_original() {
        return field.clone();
    }
    let mut masked = field.clone();
    if let Some(raw) = masked.value.as_mut()
        && !is_exact_measurement(raw)
        && !is_timestamp(raw)
    {
        let key = masked.key.to_ascii_lowercase();
        let names = key == "db" || NAMING_KEYS.iter().any(|word| key.contains(word));
        if names {
            hide_secrets([raw]);
        } else if key.contains("error") && !key.ends_with("_at") && !key.contains("_at_") {
            *raw = policy.opaque(raw).to_owned();
        }
    }
    masked
}

pub fn value(report: MemberReportView<'_>, policy: SqlDisclosure) -> Value {
    value_with(report, policy)
}

pub fn value_with(report: MemberReportView<'_>, policy: SqlDisclosure) -> Value {
    const ENTRY_LIMIT: usize = 5;
    let sources: Vec<_> = report.sources.iter().map(|s| mask_source_outcome(s, policy)).collect();
    let entries = report
        .entries
        .iter()
        .take(ENTRY_LIMIT)
        .map(|entry| {
            let groups = entry
                .groups
                .iter()
                .map(|group| {
                    let fields: Vec<_> =
                        report.group_fields(group).map(|f| mask_replication_field(f, policy)).collect();
                    json!({"title": group.title, "fields": fields})
                })
                .collect::<Vec<_>>();
            let fields: Vec<_> =
                report.fields(entry, MemberReportSurface::Compact).map(|f| mask_replication_field(f, policy)).collect();
            json!({
                "title": entry.title,
                "explanation": entry.explanation,
                "fields": fields,
                "groups": groups,
                "investigation": entry.investigation,
                "verify": entry.verify,
            })
        })
        .collect::<Vec<_>>();
    json!({
        "title": report.title,
        "summary": report.summary,
        "sources": sources,
        "limitations": report.limitations,
        "read_complete": report.read_complete,
        "native_rows": report.native_rows,
        "observed_rows": report.observed_rows,
        "entries_available": report.entries.len(),
        "entries_presented": entries.len(),
        "entries_omitted": report.entries.len() - entries.len(),
        "entries_limited": report.entries_limited || report.entries.len() > entries.len(),
        "entries": entries,
        "original_read_bounds": report.original_read_bounds.map(|(from, until)| json!({"from": from, "until": until})),
    })
}

pub(crate) fn local_operator_value(report: MemberReportView<'_>) -> Value {
    const ENTRY_LIMIT: usize = 5;
    let entries = report
        .entries
        .iter()
        .take(ENTRY_LIMIT)
        .map(|entry| {
            let groups = entry
                .groups
                .iter()
                .map(|group| json!({"title": group.title, "fields": report.group_fields(group).collect::<Vec<_>>()}))
                .collect::<Vec<_>>();
            json!({
                "title": entry.title,
                "explanation": entry.explanation,
                "fields": report.fields(entry, MemberReportSurface::Compact).collect::<Vec<_>>(),
                "groups": groups,
                "investigation": entry.investigation,
                "verify": entry.verify,
            })
        })
        .collect::<Vec<_>>();
    json!({
        "title": report.title,
        "summary": report.summary,
        "sources": report.sources,
        "limitations": report.limitations,
        "read_complete": report.read_complete,
        "native_rows": report.native_rows,
        "observed_rows": report.observed_rows,
        "entries_available": report.entries.len(),
        "entries_presented": entries.len(),
        "entries_omitted": report.entries.len() - entries.len(),
        "entries_limited": report.entries_limited || report.entries.len() > entries.len(),
        "entries": entries,
        "original_read_bounds": report.original_read_bounds.map(|(from, until)| json!({"from": from, "until": until})),
    })
}

#[cfg(test)]
mod tests {
    use super::value;
    use crate::capture_fixtures::galera::GaleraCase;
    use crate::capture_fixtures::galera::galera_evidence;
    use culprit_model::disclosure::SqlDisclosure;
    use culprit_mysql_knowledge::replication_reports::galera::GaleraReport;

    fn redacted_policy() -> SqlDisclosure {
        let engine =
            culprit_portable_roster::builtin_roster().require(&culprit_portable_roster::engine_ids::MYSQL).unwrap();
        SqlDisclosure::redacted(engine)
    }

    fn report(case: GaleraCase) -> GaleraReport {
        let (source, records) = galera_evidence(case);
        let rows = records
            .iter()
            .map(|row| {
                let culprit_core::telemetry::TelemetryRecord::Operational(row) = row else { panic!() };
                row
            })
            .collect::<Vec<_>>();
        culprit_core::analysis::galera::explain(culprit_core::evidence::OperationalRows {
            source: &source,
            observations: &rows,
            read_complete: true,
        })
        .unwrap()
    }
    #[test]
    fn canonical_compact_original_keeps_availability_exact_values_and_clock_without_private_native_identity() {
        for case in GaleraCase::ALL {
            let report = report(case);
            let value = value(report.public_view(), redacted_policy());
            assert_eq!(value["sources"], serde_json::to_value(&report.sources).unwrap());
            assert_eq!(value["native_rows"], report.native_rows.unwrap());
            assert_eq!(value["original_read_bounds"]["from"], "2020-01-01T00:00:00Z");
            assert!(value["entries"].as_array().unwrap().len() <= 5);
            if case == GaleraCase::Queued {
                assert_eq!(
                    value["entries"][0]["groups"][1]["fields"][0]["value"],
                    culprit_model::format::digits("9007199254740993".into())
                );
            }
            if case == GaleraCase::NativeNulls {
                assert!(value["entries"][0]["groups"][0]["fields"][0]["value"].is_null());
            }
            for private in [
                "aaaaaaaa-0000-4000-8000-000000000001",
                "bbbbbbbb-0000-4000-8000-000000000002",
                "private-galera-process-canary",
                "iFL88RG7XPipmQ5HOnA9iLqJw6w=",
                "manifest_sha256",
                "qualifiers",
            ] {
                assert!(!value.to_string().contains(private), "{private}");
            }
        }
    }
    #[test]
    fn unavailable_original_does_not_regain_clock_identity_or_zero_count_in_compact_output() {
        let report = culprit_mysql_knowledge::replication_reports::galera::unavailable(&culprit_model::message!(
            "view.galera.invalid"
        ));
        let value = value(report.public_view(), redacted_policy());
        assert!(value["original_read_bounds"].is_null());
        assert!(value["native_rows"].is_null());
        assert!(value["entries"].as_array().unwrap().is_empty());
        assert_eq!(value["sources"][0]["state"], "unavailable");
    }
}
