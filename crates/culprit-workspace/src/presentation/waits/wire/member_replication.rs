//! Bounded compact output omits native identities and authenticated receipt internals.
use culprit_check_kit::replication::{MemberReportSurface, MemberReportView};
use culprit_model::replication::ReplicationField;
use culprit_model::{SensitiveKind, disclosure::SqlDisclosure};
use serde_json::{Value, json};

use crate::presentation::mask::{IdentityMasker, is_exact_measurement, is_timestamp, mask_source_outcome};

pub(super) fn mask_replication_field(
    field: &ReplicationField,
    policy: SqlDisclosure,
    masker: &IdentityMasker<'_>,
) -> ReplicationField {
    if policy.allows_original() {
        return field.clone();
    }
    let mut masked = field.clone();
    if let Some(raw) = masked.value.as_mut()
        && !is_exact_measurement(raw)
        && !is_timestamp(raw)
    {
        let key = masked.key.to_ascii_lowercase();
        let kind = if key.contains("file") || key.contains("path") {
            Some(SensitiveKind::FilePath)
        } else if key.contains("host") || key.contains("endpoint") || key.contains("address") || key.contains("server")
        {
            Some(SensitiveKind::HostEndpoint)
        } else if key.contains("database") || key == "db" {
            Some(SensitiveKind::DatabaseName)
        } else if key.contains("user") || key.contains("login") {
            Some(SensitiveKind::LoginName)
        } else if key.contains("slot") {
            Some(SensitiveKind::ReplicationSlot)
        } else if key.contains("channel") || key.contains("member") || key.contains("replica") {
            Some(SensitiveKind::Replica)
        } else if key.contains("group_name") || key.contains("cluster_name") || key.contains("node_name") {
            Some(SensitiveKind::NativeIdentity)
        } else {
            None
        };
        if let Some(kind) = kind {
            *raw = masker.mask(kind, raw);
        } else if key.contains("error") && !key.ends_with("_at") && !key.contains("_at_") {
            *raw = policy.opaque(raw).to_owned();
        }
    }
    masked
}

pub fn value(report: MemberReportView<'_>, policy: SqlDisclosure) -> Value {
    value_with(report, policy, &IdentityMasker::unstamped())
}

pub fn value_with(report: MemberReportView<'_>, policy: SqlDisclosure, masker: &IdentityMasker<'_>) -> Value {
    const ENTRY_LIMIT: usize = 5;
    let sources: Vec<_> = report.sources.iter().map(|s| mask_source_outcome(s, policy, masker)).collect();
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
                        report.group_fields(group).map(|f| mask_replication_field(f, policy, masker)).collect();
                    json!({"title": group.title, "fields": fields})
                })
                .collect::<Vec<_>>();
            let fields: Vec<_> = report
                .fields(entry, MemberReportSurface::Compact)
                .map(|f| mask_replication_field(f, policy, masker))
                .collect();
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
        culprit_core::analysis::galera::explain(culprit_core::analysis::galera::GaleraEvidence {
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
            "view.galera.sharing_withheld"
        ));
        let value = value(report.public_view(), redacted_policy());
        assert!(value["original_read_bounds"].is_null());
        assert!(value["native_rows"].is_null());
        assert!(value["entries"].as_array().unwrap().is_empty());
        assert_eq!(value["sources"][0]["state"], "unavailable");
    }
}
