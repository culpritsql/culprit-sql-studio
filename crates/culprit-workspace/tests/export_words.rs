//! What the exports say, word for word: the Markdown and HTML a person saves or shares (a finding, a report, a plan, a
//! comparison, a verification). Their words come from the language catalog (locales/en.json); these tests hold the
//! English to what the exports said when their words were written in code.
//!
//! The browser demo's `fixtures/share.sample.json` already holds a comparison's exports and the first findings' HTML as
//! the code makes them: those are compared with it. The rest are pinned in `tests/words/<name>.txt`; to write a pin
//! from the code as it is, run its test with `CULPRIT_PIN_RECORD=1`.

use std::path::{Path, PathBuf};

use culprit_core::{Report, compare_reports};
use culprit_model::i18n::ReportText;
use culprit_model::reports::verification::{VerifiedFinding, VerifyStatus};
use culprit_workspace::export::{self, ExportNote, ExportOptions};

use crate::plan_samples::captured;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn report(name: &str) -> Report {
    serde_json::from_str(&std::fs::read_to_string(root().join("fixtures").join(name)).unwrap()).unwrap()
}

fn share_sample() -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(root().join("fixtures/share.sample.json")).unwrap()).unwrap()
}

/// An export is stamped with the minute it was made: the rest of it is what has to match.
fn unstamped(text: &str) -> String {
    let mut out = text.to_string();
    let mut from = 0;
    while let Some(at) = out[from..].find("Exported from Culprit on ").map(|at| at + from) {
        let start = at + "Exported from Culprit on ".len();
        let Some(end) = out[start..].find(" UTC").map(|end| end + start) else { break };
        out.replace_range(start..end, "<when>");
        from = start;
    }
    out
}

/// `text` is what `tests/words/<name>.txt` holds, word for word (a page's style sheet left out: it has no words); with
/// `CULPRIT_PIN_RECORD` set, it is written there.
#[track_caller]
pub(crate) fn pin(name: &str, text: &str) {
    let mut text = text.to_string();
    let mut from = 0;
    while let Some(at) = text[from..].find("<style>").map(|at| at + from + "<style>".len()) {
        let Some(end) = text[at..].find("</style>").map(|end| end + at) else { break };
        text.replace_range(at..end, "…");
        from = at;
    }
    let text = text.as_str();
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/words").join(format!("{name}.txt"));
    if std::env::var_os("CULPRIT_PIN_RECORD").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        return;
    }
    let pinned = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    if text == pinned {
        return;
    }
    let (said, was): (Vec<&str>, Vec<&str>) = (text.lines().collect(), pinned.lines().collect());
    let at = said.iter().zip(&was).position(|(a, b)| a != b).unwrap_or(said.len().min(was.len()));
    panic!(
        "{name}: line {} differs\n  said:   {}\n  pinned: {}",
        at + 1,
        said.get(at).unwrap_or(&"<nothing>"),
        was.get(at).unwrap_or(&"<nothing>")
    );
}

#[test]
fn the_browser_demos_plan_exports_are_the_exports_of_the_samples() {
    let sample = share_sample();
    let saved = sample["compares"].as_array().expect("compares");
    let options = ExportOptions::default();
    let samples = captured::samples();
    assert_eq!(saved.len(), samples.len());
    for (sample, saved) in samples.into_iter().zip(saved) {
        let [a, b] = sample.plans;
        let [name_a, name_b] = sample.names;
        let said = [
            (
                "markdown",
                crate::fixture_admission::fixture_diff_file(
                    (&a, &name_a),
                    (&b, &name_b),
                    culprit_model::plan::export::ExportFormat::Markdown,
                    &options,
                    "2026-11-22 12:30 UTC",
                )
                .unwrap()
                .contents,
            ),
            (
                "html",
                crate::fixture_admission::fixture_diff_file(
                    (&a, &name_a),
                    (&b, &name_b),
                    culprit_model::plan::export::ExportFormat::Html,
                    &options,
                    "2026-11-22 12:30 UTC",
                )
                .unwrap()
                .contents,
            ),
        ];
        for (key, text) in said {
            assert_eq!(unstamped(&text), unstamped(saved[key].as_str().unwrap()), "{name_a} → {name_b}: {key}");
        }
        let plans = [
            crate::fixture_admission::fixture_plan_file(
                &a,
                &name_a,
                culprit_model::plan::export::ExportFormat::Markdown,
                &options,
                "2026-11-22 12:30 UTC",
            )
            .unwrap()
            .contents,
            crate::fixture_admission::fixture_plan_file(
                &b,
                &name_b,
                culprit_model::plan::export::ExportFormat::Markdown,
                &options,
                "2026-11-22 12:30 UTC",
            )
            .unwrap()
            .contents,
        ];
        for (i, text) in plans.iter().enumerate() {
            assert_eq!(unstamped(text), unstamped(saved["plan_markdown"][i].as_str().unwrap()), "{name_a}: plan {i}");
        }
    }
}

#[test]
fn the_browser_demos_finding_pages_are_the_pages_of_the_demo_reports() {
    let sample = share_sample();
    let saved = sample["findings"].as_object().expect("findings");
    let options = ExportOptions::default();
    for file in ["mssql-demo.report.json", "pg-demo.report.json", "mysql-demo.report.json", "mariadb-demo.report.json"]
    {
        let r = report(file);
        for f in r.findings.iter().take(3) {
            let key = format!("{}|{}", r.snapshot.connection, f.id);
            let page = saved[&key]["html"].as_str().unwrap_or_else(|| panic!("{key}: no page"));
            assert_eq!(
                unstamped(
                    &culprit_workspace::export::finding_html_in(
                        &crate::fixture_admission::admit_report(&r),
                        f,
                        &options
                    )
                    .unwrap()
                ),
                unstamped(page),
                "{key}"
            );
        }
    }
}

#[test]
fn export_notes_apply_the_same_disclosure_as_the_share_title_before_rendering() {
    use crate::fixture_admission::{admit_report, fixture_diff_file, fixture_plan_file};
    use culprit_model::plan::export::ExportFormat;

    const TITLE: &str = "Author heading 'QqNoteHeading197aXz'";
    const DETAIL: &str = "Author detail \"QqNoteDetail47mZ\"";
    const FIX: &str = "Author fix [QqNoteFix27mJ]";
    const CAPTION: &str = "Plan caption 'QqCaption635nMd'";
    const WHEN: &str = "2026-11-22 12:30 UTC";
    let [a, b] = captured::samples().into_iter().next().unwrap().plans;
    let report = report("mssql-demo.report.json");
    let admitted = admit_report(&report);
    let workload = report.snapshot.workload.as_ref().unwrap();
    let finding = report
        .findings
        .iter()
        .find(|f| {
            f.queries
                .first()
                .and_then(|reference| workload.query(&reference.id))
                .is_some_and(|query| query.plan.is_some())
        })
        .expect("demo finding linked to a plan");

    for redact in [true, false] {
        let reader = if redact { ExportOptions::default() } else { ExportOptions::for_local_reader() };
        let options = reader.with_notes(vec![ExportNote {
            title: TITLE.into(),
            detail: Some(DETAIL.into()),
            fix: Some(FIX.into()),
            node: Some(b.root.id),
        }]);
        let check_notes = |document: &str| {
            for label in ["Author heading", "Author detail", "Author fix"] {
                assert!(document.contains(label), "missing {label}");
            }
            for private in ["QqNoteHeading197aXz", "QqNoteDetail47mZ", "QqNoteFix27mJ"] {
                assert_eq!(document.contains(private), !redact, "disclosure of {private}");
            }
        };
        for format in [ExportFormat::Markdown, ExportFormat::Html] {
            let plan = fixture_plan_file(&b, CAPTION, format, &options, WHEN).unwrap();
            let diff = fixture_diff_file((&a, "Before"), (&b, CAPTION), format, &options, WHEN).unwrap();
            for document in [plan.contents, diff.contents] {
                assert!(document.contains("Plan caption"));
                assert_eq!(document.contains("QqCaption635nMd"), !redact);
                check_notes(&document);
            }
        }
        check_notes(&export::finding_markdown_in(&admitted, finding, &options).unwrap());
        check_notes(&export::finding_html_in(&admitted, finding, &options).unwrap());
    }
}

/// Every plan page of the captured samples, and the first sample as Markdown and HTML with its values and notes.
#[test]
fn plan_pages_say_what_they_said() {
    let redacted = ExportOptions::default();
    let mut pages = Vec::new();
    for sample in captured::samples() {
        for (plan, name) in sample.plans.iter().zip(&sample.names) {
            pages.push(format!(
                "=== {name}\n{}",
                unstamped(
                    &crate::fixture_admission::fixture_plan_file(
                        plan,
                        name,
                        culprit_model::plan::export::ExportFormat::Html,
                        &redacted,
                        "2026-11-22 12:30 UTC"
                    )
                    .unwrap()
                    .contents
                )
            ));
        }
    }
    pin("plan-pages", &pages.join("\n"));
    let sample = captured::samples().into_iter().next().unwrap();
    let plan = &sample.plans[1];
    let node = plan.hottest().map(|n| n.id);
    let raw = ExportOptions::for_local_reader().with_notes(vec![
        ExportNote {
            title: "A note on a step".into(),
            detail: Some("Its detail.".into()),
            fix: Some("Its fix.".into()),
            node,
        },
        ExportNote { title: "A note on the plan".into(), detail: None, fix: None, node: None },
    ]);
    pin(
        "plan-raw",
        &format!(
            "{}\n=== html\n{}",
            unstamped(
                &crate::fixture_admission::fixture_plan_file(
                    plan,
                    "A plan",
                    culprit_model::plan::export::ExportFormat::Markdown,
                    &raw,
                    "2026-11-22 12:30 UTC"
                )
                .unwrap()
                .contents
            ),
            unstamped(
                &crate::fixture_admission::fixture_plan_file(
                    plan,
                    "A plan",
                    culprit_model::plan::export::ExportFormat::Html,
                    &raw,
                    "2026-11-22 12:30 UTC"
                )
                .unwrap()
                .contents
            )
        ),
    );
}

/// The first findings of a report, so the summary table, the findings in full and "the other N findings" all show.
fn shortened(name: &str, keep: usize) -> Report {
    let mut r = report(name);
    r.findings.truncate(keep);
    r
}

/// Formatter coverage must survive ranking changes. Missing cases require an explicit fixture review.
fn finding_samples<'a>(report: &'a Report, ids: &[&str]) -> Vec<&'a culprit_core::Finding> {
    ids.iter()
        .map(|id| {
            report
                .findings
                .iter()
                .find(|finding| finding.id == *id)
                .unwrap_or_else(|| panic!("{}: expected export sample {id} is missing", report.snapshot.connection))
        })
        .collect()
}

#[test]
fn report_exports_say_what_they_said() {
    for (file, name, raws) in [("mssql-demo.report.json", "mssql", true), ("pg-demo.report.json", "pg", false)] {
        let r = shortened(file, 7);
        for (redact, how) in [(true, "redacted"), (false, "raw")].into_iter().filter(|(redact, _)| *redact || raws) {
            let options = if redact { ExportOptions::default() } else { ExportOptions::for_local_reader() };
            pin(
                &format!("report-{name}-{how}"),
                &format!(
                    "{}\n=== html\n{}",
                    unstamped(
                        &culprit_workspace::export::report_markdown_in(
                            &crate::fixture_admission::admit_report(&r),
                            &options
                        )
                        .unwrap()
                    ),
                    unstamped(
                        &culprit_workspace::export::report_html_in(
                            &crate::fixture_admission::admit_report(&r),
                            &options
                        )
                        .unwrap()
                    )
                ),
            );
        }
    }
    let options = ExportOptions::default();
    let (none, one) = (shortened("mysql-demo.report.json", 0), shortened("mysql-demo.report.json", 1));
    pin(
        "report-mysql-none-and-one",
        &[
            unstamped(
                &culprit_workspace::export::report_markdown_in(
                    &crate::fixture_admission::admit_report(&none),
                    &options,
                )
                .unwrap(),
            ),
            unstamped(
                &culprit_workspace::export::report_html_in(&crate::fixture_admission::admit_report(&none), &options)
                    .unwrap(),
            ),
            unstamped(
                &culprit_workspace::export::report_markdown_in(&crate::fixture_admission::admit_report(&one), &options)
                    .unwrap(),
            ),
            unstamped(
                &culprit_workspace::export::report_html_in(&crate::fixture_admission::admit_report(&one), &options)
                    .unwrap(),
            ),
        ]
        .join("\n=== next\n"),
    );
}

#[test]
fn finding_exports_with_their_values_say_what_they_said() {
    let options = ExportOptions::for_local_reader();
    let mut out = Vec::new();
    let samples: &[(&str, &[&str])] = &[
        ("mssql-demo.report.json", &["failing-query:263", "failing-query:246", "heavy-query:138", "lock-time:143"]),
        ("pg-demo.report.json", &["temp-spill:9065391607317686058", "filtered-scan:public.orders(customer_id)"]),
        (
            "mysql-demo.report.json",
            &["failing-query:4515abd524a46f37", "lock-time:4167fe7f2c20deb7", "heavy-query:4167fe7f2c20deb7"],
        ),
        ("sqlite-demo.report.json", &["unindexed-fk:main.orders(customer_id)"]),
    ];
    for &(file, ids) in samples {
        let r = report(file);
        for f in finding_samples(&r, ids) {
            out.push(format!(
                "=== {file} {}\n{}",
                f.id,
                unstamped(
                    &culprit_workspace::export::finding_markdown_in(
                        &crate::fixture_admission::admit_report(&r),
                        f,
                        &options
                    )
                    .unwrap()
                )
            ));
            out.push(unstamped(
                &culprit_workspace::export::finding_html_in(&crate::fixture_admission::admit_report(&r), f, &options)
                    .unwrap(),
            ));
        }
    }
    pin("findings-raw", &out.join("\n"));
}

#[test]
fn landing_two_pin_finding_share_export_uses_the_selected_variant() {
    let mut report = report("mssql-demo.report.json");
    let mut finding = finding_samples(&report, &["heavy-query:138"])[0].clone();
    let case = crate::plan_view::inputs::cases().into_iter().find(|case| case.name == "slow-variant").unwrap();
    let mut query = case.query.unwrap();
    finding.queries[0].id = query.id.clone();
    finding.queries[0].plan_node = Some(case.plan.root.id);
    query.plan = Some(case.plan);
    report.snapshot.workload.as_mut().unwrap().queries = vec![query];
    let markdown = culprit_workspace::export::finding_markdown_in(
        &crate::fixture_admission::admit_report(&report),
        &finding,
        &ExportOptions::for_local_reader(),
    )
    .unwrap();
    assert!(markdown.contains(
        "Its runs read 322 pages a run; the plan's estimated cost is too small to say where that reading happens, so no share of it is put on one step."
    ), "{markdown}");
}

#[test]
fn digest_details_say_what_they_said() {
    let mut out = Vec::new();
    let samples: &[(&str, &[&str])] = &[
        (
            "mssql-demo.report.json",
            &[
                "failing-query:263",
                "failing-query:246",
                "hot-rows:shop.orders",
                "plan-insights:nested-loops:query-263",
                "heavy-query:138",
                "lock-time:138",
                "lock-time:143",
            ],
        ),
        (
            "pg-demo.report.json",
            &[
                "temp-spill:9065391607317686058",
                "filtered-scan:public.orders(customer_id)",
                "planning-time:-967240904657798800",
                "replica-lag:analytics_slot",
            ],
        ),
        (
            "mysql-demo.report.json",
            &[
                "failing-query:4515abd524a46f37",
                "lock-time:4167fe7f2c20deb7",
                "chatty-query:9b30e6ad79d940fe",
                "temp-spill:04cd7be9c366fadc",
                "heavy-query:4167fe7f2c20deb7",
            ],
        ),
    ];
    for &(file, ids) in samples {
        let r = report(file);
        let admitted = crate::fixture_admission::admit_report(&r);
        let snapshot = admitted.snapshot();
        for f in finding_samples(&r, ids) {
            let detail = export::finding_detail_in(&admitted, f).unwrap();
            // The public digest displays SQL text. Typed wire fragments stay on disk.
            let rendered = culprit_model::present_json_pretty_with_map(
                &detail,
                culprit_model::AdvicePresentation::redacted_for(snapshot.engine()),
                culprit_model::presentation_map_for_roster(
                    snapshot.roster(),
                    culprit_model::AdviceDisclosure::Redacted,
                ),
            )
            .unwrap();
            let document: serde_json::Value = serde_json::from_str(&rendered).unwrap();
            if detail.fix.as_ref().is_some_and(|fix| fix.sql.is_some()) {
                assert!(document["fix"]["sql"].is_string(), "{file}: {}", f.id);
            }
            out.push(format!("=== {file} {}", f.id));
            out.push(rendered);
        }
    }
    pin("digest-details", &out.join("\n"));
}

#[test]
fn verification_markdown_says_what_it_said() {
    let mut out = Vec::new();
    for file in ["mssql-demo.report.json", "pg-demo.report.json"] {
        let before = report(file);
        let mut after = before.clone();
        let at = chrono::DateTime::parse_from_rfc3339(&after.snapshot.taken_at).unwrap() + chrono::Duration::hours(1);
        after.snapshot.taken_at = at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let gone = after.findings.remove(0);
        if let Some(assessed) = after.assessments.iter_mut().find(|a| a.check == gone.check.as_str()) {
            assessed.status = culprit_model::check_evidence::CheckStatus::Assessed;
            assessed.reason = None;
        }
        let mut added = after.findings[0].clone();
        added.id = culprit_model::FindingId::parse("missing-index:shop.brand_new(col)").expect("fixture finding ID");
        added.title = "A new finding".into();
        after.findings.push(added);
        let mut v = compare_reports(&before, &after, &[]);
        v.findings.push(VerifiedFinding {
            id: "no-such:id".into(),
            title: ReportText::display_only("Something unknown"),
            status: VerifyStatus::Unknown,
            before: Some(ReportText::display_only("12 ms")),
            after: None,
            note: Some(ReportText::display_only("A note about it.")),
        });
        let raw = ExportOptions::for_local_reader();
        out.push(format!("=== {file}\n{}", export::verification_markdown(&v, &raw)));
    }
    pin("verification", &out.join("\n"));
}

mod plan_exports;
