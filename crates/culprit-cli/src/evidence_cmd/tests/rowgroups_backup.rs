use super::*;
use culprit_workspace::evidence::ArchivedReport;
#[test]
fn selected_rowgroups_and_backup_archive_analyses_select_only_original_operational_rows() {
    let family = EvidenceFamily::OperationalSamples;
    let group_replication = ArchivedReport { name: "group-replication", family, primary: None };
    for (name, kind) in [
        (
            "columnstore-rowgroups",
            Analysis::Report(ArchivedReport { name: "columnstore-rowgroups", family, primary: None }),
        ),
        ("backup-history", Analysis::Report(ArchivedReport { name: "backup-history", family, primary: None })),
        ("table-memory", Analysis::Report(ArchivedReport { name: "table-memory", family, primary: None })),
        ("group-replication", Analysis::Report(group_replication)),
    ] {
        for (options, format) in [(&["--json"][..], Format::Json), (&[][..], Format::Text)] {
            let args = analyze_args(name, options);
            assert!(args.analysis == kind);
            args.validate_selection().unwrap();
            let request = args.common.request(args.analysis.families(), format).unwrap();
            assert_eq!(request.families, [EvidenceFamily::OperationalSamples]);
            assert!(request.budget.recovery_payloads.is_none());
        }
        for option in [
            "--activity-range",
            "--definitions-range",
            "--compilation-baseline",
            "--cache-baseline",
            "--blocking-range",
        ] {
            assert!(analyze_args(name, &[option, &"a".repeat(64)]).validate_selection().is_err(), "{name}:{option}");
        }
    }
}
