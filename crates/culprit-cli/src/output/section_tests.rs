use culprit_model::presentation::section::Section;
use culprit_model::{SectionCell, SensitiveKind, t};
use culprit_workspace::fixture_admission::{
    cases::SuspectPageHistoryCase, recorded::suspect_page_history_section as report,
};

#[test]
fn human_original_history_preserves_counts_native_local_time_and_all_historical_limits() {
    for case in SuspectPageHistoryCase::ALL {
        let report = report(case);
        let text = Section::Generic(&report).text();
        assert!(text.contains(&report.body.summary.as_ref().unwrap().to_string()));
        for limitation in &report.header.limitations {
            assert!(text.contains(&limitation.to_string()));
        }
        for key in ["active_rows", "retained_rows"] {
            if let Some(value) = report.value(key) {
                assert!(text.contains(&value.shown()));
            }
        }
        for private in ["private-member", "private-process", "private-database-guid", "manifest_sha256", "qualifiers"] {
            assert!(!text.contains(private));
        }
    }
}
#[test]
fn native_database_labels_are_escaped_without_changing_the_original_report() {
    let mut report = report(SuspectPageHistoryCase::Active);
    let database = report.body.values.iter_mut().find(|value| value.key == "database").unwrap();
    database.cell =
        SectionCell::Private { identity: SensitiveKind::DatabaseName, value: "shop\n\u{1b}[31m🧪".into() };
    let before = serde_json::to_value(&report).unwrap();
    let text = Section::Generic(&report).text();
    assert!(!text.contains("shop\n"));
    assert!(!text.contains('\u{1b}'));
    assert!(text.contains("🧪"));
    assert_eq!(serde_json::to_value(&report).unwrap(), before);
}

#[test]
fn point_utc_and_last_active_native_local_time_keep_separate_labels_and_values() {
    let report = report(SuspectPageHistoryCase::Active);
    let point = report.value("observed_at").unwrap().shown();
    let local = report.value("last_active_at").unwrap().shown();
    let from = report.value("observed_from").unwrap().shown();
    let until = report.value("observed_until").unwrap().shown();
    assert_ne!(point, from);
    assert_ne!(point, until);
    let before = serde_json::to_value(&report).unwrap();
    let text = Section::Generic(&report).text();
    assert!(text.contains(&t!(
        "view.counter_ratios.cli.metric",
        label = t!("view.database_properties.native_clock"),
        value = &point
    )));
    assert!(text.contains(&t!(
        "view.counter_ratios.cli.metric",
        label = t!("view.suspect_pages.last_active_time"),
        value = &local
    )));
    assert!(!text.contains(&format!("{local}Z")), "the native local maximum has no established UTC offset");
    assert_eq!(serde_json::to_value(&report).unwrap(), before);
}

#[test]
fn shared_sections_preserve_table_order_and_distinguish_zero_from_missing() {
    use culprit_model::{SectionColumn, SectionTable, Unit};
    let mut section = report(SuspectPageHistoryCase::Active);
    section.body.tables = vec![SectionTable {
        columns: vec![
            SectionColumn { key: "zero".into(), label: culprit_model::LocalizedText::engine("Measured") },
            SectionColumn { key: "missing".into(), label: culprit_model::LocalizedText::engine("Unavailable") },
        ],
        rows: vec![
            [
                ("zero".into(), SectionCell::Number { value: 0.0, unit: Unit::Count }),
                ("missing".into(), SectionCell::Missing),
            ]
            .into(),
        ],
    }];
    let text = Section::Generic(&section).text();
    assert!(text.contains(&format!("Measured | Unavailable\n0 | {}", t!("ui.common.unknown"))));
    assert!(Section::Generic(&section).markdown().contains(&text));
    let public = culprit_model::presentation::section::public_generic(&section);
    assert_eq!(public.body.tables, section.body.tables);
    assert!(public.header.provenance.database.is_none());
}
