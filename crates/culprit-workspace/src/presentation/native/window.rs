//! Plain bounded archive presentation reuses the existing incident, workload and native comparison text owners.
use super::cases::sentences;
use culprit_checks::case::words;
use culprit_core::{WarehouseWindowReport, WindowWorkload};
use culprit_model::{error::Result, error_detail::DeliveryProblem, format, t};
use culprit_protocol::derived_diagnosis::{ListedRing, ListedStatements, RankedAnswers, RankedStatement};
const TEXT_CHARS: usize = 2048;
fn text(value: &str) -> String {
    format::escaped_preview(value, TEXT_CHARS).text
}
/// SQL to read or copy, or advice in paragraphs: its line breaks stay.
fn lines(text: &str) -> String {
    format::terminal_excerpt(text, TEXT_CHARS).text
}
pub fn window(report: &WarehouseWindowReport, roster: &culprit_model::Roster) -> Result<String> {
    let mut paragraphs = vec![t!(
        "window.cli.scope",
        from = text(&report.request.window.from),
        until = text(&report.request.window.until),
        as_of = text(&report.request.as_of)
    )];
    paragraphs.extend(report.qualifications.iter().map(|reason| text(reason)));
    paragraphs.extend(answers(&report.answers));
    if !report.incidents.incidents.is_empty() || !report.incidents.history.entries.is_empty() {
        paragraphs.push(super::incidents(&report.incidents));
    }
    for analysis in &report.published {
        paragraphs.push(t!(
            "window.cli.analysis",
            alias = text(&analysis.context.description.display.connection_alias),
            from = text(&analysis.context.description.observed_from),
            until = text(&analysis.context.description.observed_until)
        ));
        paragraphs.extend(analysis.limitations.iter().map(|reason| text(reason)));
        for row in &analysis.findings {
            let finding = &row.finding.finding;
            paragraphs.push(t!("window.cli.finding", title = text(&finding.title), summary = text(&finding.summary)));
            paragraphs.push(text(&row.placement.qualification));
            if let Some(fix) = &finding.fix {
                paragraphs.push(t!("window.cli.action", action = lines(&fix.summary)));
                if let Some(sql) = &fix.sql {
                    let policy = culprit_model::disclosure::SqlDisclosure::redacted(roster.require(row.engine())?);
                    paragraphs.push(lines(&policy.present_suggested(sql)?));
                }
            }
            for verify in &finding.verify {
                paragraphs.push(t!("window.cli.verify", verify = lines(verify)));
            }
            paragraphs.push(super::cases::case(row.engine(), &row.finding.case));
            paragraphs.extend(row.finding.unlinked_note());
            paragraphs.push(t!("window.reader.historical_guidance"));
        }
        for row in &analysis.changes {
            let change = &row.change.change;
            paragraphs.push(t!("window.cli.change", at = text(&change.at), title = text(change.title.text())));
            if let Some(detail) = &change.detail {
                paragraphs.push(text(detail.text()));
            }
            paragraphs.push(text(&row.placement.qualification));
        }
    }
    match &report.workload {
        WindowWorkload::NotRequested => paragraphs.push(t!("window.reader.workload_not_requested")),
        WindowWorkload::Evaluated { analysis } => {
            for section in &analysis.sections {
                paragraphs.push(t!(
                    "window.cli.native_section",
                    from = text(&section.observed.from),
                    until = text(&section.observed.until)
                ));
                paragraphs.push(super::query_result(&section.analysis));
                if let Some(changes) = &section.comparison.changes {
                    paragraphs.push(text(&changes.summary));
                    for query in &changes.queries {
                        paragraphs.push(text(&query.headline));
                        if let Some(reason) = &query.reason {
                            paragraphs.push(text(reason));
                        }
                        paragraphs.push(lines(&query.text));
                    }
                }
            }
        }
    }
    if let Some(telemetry) = &report.telemetry {
        paragraphs.extend(telemetry.machines.iter().map(|said| text(said.text())));
        for point in &telemetry.jobs {
            if let culprit_protocol::WindowNativeClock::Observation { from, until } = &point.native_clock {
                paragraphs.push(t!("window.cli.native_section", from = from.as_str(), until = until.as_str()));
            }
            paragraphs.push(culprit_model::presentation::section::Section::Jobs(&point.section).text());
        }
    }
    for (index, choice) in window_artifact_choices(report).iter().enumerate() {
        paragraphs.push(t!(
            "artifact.cli.choice",
            index = format::digits((index + 1).to_string()),
            title = text(choice.title)
        ));
    }
    if let Some(next) = &report.next {
        // This is an opaque copied continuation, not a manually supplied capture identity or read authority.
        let cursor = serde_json::to_string(next).map_err(|_| DeliveryProblem::Integrity.error())?;
        paragraphs.push(t!("window.cli.next", as_of = text(&report.request.as_of), cursor = cursor));
    }
    Ok(paragraphs.join("\n\n") + "\n")
}

/// The list comes ready from the archive's reader. Everything about each case follows further down.
fn answers(listed: &RankedAnswers) -> Vec<String> {
    let mut paragraphs = Vec::new();
    if !listed.worst.is_empty() {
        let (cases, shown) = (listed.cases, listed.worst.len());
        let count = |n: f64| format::count(n);
        paragraphs.push(t!("window.cli.answers", n = cases, count = count(cases.into()), shown = count(shown as f64)));
    }
    for (index, answer) in listed.worst.iter().enumerate() {
        let rank = format::digits((index + 1).to_string());
        paragraphs.push(t!("window.cli.answer", rank = rank, title = text(&answer.title)));
        paragraphs.extend(answer.moments.as_ref().map(|moments| culprit_checks::moments::listed(moments).render()));
        paragraphs.extend(answer.headline.as_deref().map(text));
        match &answer.statements {
            Some(ListedStatements::First(RankedStatement { kind, sql: Some(sql) })) => {
                paragraphs.extend([words::answered(*kind).render(), lines(sql)]);
            }
            Some(ListedStatements::Ring(ListedRing { first, more })) => {
                for member in first {
                    paragraphs.push(sentences(&words::member_of_ring(member)));
                    paragraphs.extend(member.sql.as_deref().map(lines));
                }
                paragraphs.extend(words::more_in_ring(*more).map(|more| more.render()));
            }
            Some(ListedStatements::First(RankedStatement { sql: None, .. })) | None => {}
        }
    }
    paragraphs
}

pub fn artifacts(report: &culprit_core::WarehouseArtifactReport) -> String {
    use culprit_model::plan::DefinitionPayload;
    use culprit_protocol::WarehouseArtifactText;
    let mut paragraphs = report.qualifications.iter().map(|reason| text(reason)).collect::<Vec<_>>();
    for row in &report.records {
        paragraphs.push(t!(
            "artifact.cli.original",
            source = text(&row.source),
            from = text(&row.collected_from),
            until = text(&row.collected_until)
        ));
        for artifact in &row.artifacts {
            paragraphs.push(text(&artifact.label));
            match &artifact.payload {
                WarehouseArtifactText::Complete { payload: DefinitionPayload::Available { text, .. } } => {
                    paragraphs.push(format::terminal_text(text).into_owned())
                }
                WarehouseArtifactText::Complete { .. } => paragraphs.push(t!("artifact.ui.unavailable")),
                _ => paragraphs.push(t!("artifact.ui.slice")),
            }
            paragraphs.extend(artifact.limitations.iter().map(|reason| text(reason)));
        }
    }
    paragraphs.join("\n\n") + "\n"
}

/// Borrowed choices are always selected again from the exact authenticated window on detail read.
pub fn window_artifact_choices(
    report: &culprit_core::WarehouseWindowReport,
) -> Vec<culprit_evidence::reader_contract::archive::WindowArtifactChoice<'_>> {
    culprit_evidence::reader_contract::archive::artifact_choices(report.incidents.incidents.iter(), &report.published)
}

#[cfg(test)]
mod tests {
    use culprit_model::{
        UtcInstant,
        derived_diagnosis::{AnsweredStatementKind as Kind, DerivedAttributionStatus},
        finding::Confidence,
        t,
    };
    use culprit_protocol::{
        ActivityWaitOwner,
        derived_diagnosis::{
            DerivedAnswerKind, ListedMember, ListedRing, ListedStatements, RankedAnswer, RankedAnswers,
            RankedStatement, participants::DerivedActor,
        },
    };

    fn listed(statements: ListedStatements) -> Vec<String> {
        let at = UtcInstant::parse("2020-01-01T12:00:00Z").unwrap();
        let answer = RankedAnswer {
            kind: DerivedAnswerKind::Incident,
            case_id: "case".into(),
            analysis_id: "analysis".into(),
            title: "Requests wait for a lock".into(),
            headline: None,
            statements: Some(statements),
            status: DerivedAttributionStatus::CandidatesOnly,
            confidence: Confidence::Low,
            score: 40.0,
            action: None,
            is_open: true,
            moments: None,
            seen_from: at.clone(),
            seen_until: at,
            readings: 1,
        };
        super::answers(&RankedAnswers { cases: 1, worst: vec![answer] })
    }

    /// Somebody who reads only this list must not take a statement that waited for the one that is responsible.
    #[test]
    fn a_statement_in_the_list_says_first_what_it_is_in_its_case() {
        for (kind, role) in [
            (Kind::Responsible, t!("view.case.statement.responsible")),
            (Kind::Supported, t!("view.case.statement.supported")),
            (Kind::SupportedBatch, t!("view.case.statement.supported_batch")),
            (Kind::Possible, t!("view.case.statement.possible")),
            (Kind::InRing, t!("view.case.statement.in_ring")),
            (Kind::InRingBatch, t!("view.case.statement.in_ring_batch")),
            (Kind::InLine, t!("view.case.statement.in_line")),
            (Kind::Suffered, t!("view.case.statement.suffered")),
            (Kind::Current, t!("view.case.statement.current")),
            (Kind::Previous, t!("view.case.statement.previous")),
        ] {
            let first =
                |sql: Option<&str>| listed(ListedStatements::First(RankedStatement { kind, sql: sql.map(Into::into) }));
            assert_eq!(first(Some("SELECT 1"))[2..], [role.clone(), "SELECT 1".into()], "{kind:?}");
            assert_eq!(first(None).len(), 2, "a role without a text says nothing here");
        }
    }

    #[test]
    fn those_who_waited_for_each_other_stand_together_and_the_one_that_the_server_ended_says_so() {
        let member = |id: &str, sql: Option<&str>| ListedMember {
            actor: Some(DerivedActor::WaitOwner(ActivityWaitOwner::Session { id: id.into(), generation: None })),
            sql: sql.map(Into::into),
            is_only_a_batch: false,
            was_ended: false,
        };
        let ended = ListedMember { was_ended: true, ..member("82", Some("UPDATE b SET n = ?")) };
        let ring = |first: Vec<ListedMember>, more| {
            let shown = listed(ListedStatements::Ring(ListedRing { first, more }))[2..].to_vec();
            assert!(!shown.iter().any(|said| said.contains("may be responsible")), "{shown:#?}");
            shown
        };
        let both = [
            "Session 82 waited with this statement. The server ended it so that the others could go on.",
            "UPDATE b SET n = ?",
            "Session 81 waited with this statement.",
            "UPDATE a SET n = ?",
        ];
        let first = || vec![ended.clone(), member("81", Some("UPDATE a SET n = ?"))];
        assert_eq!(ring(first(), 0), both);
        assert_eq!(ring(first(), 1), [&both[..], &["And 1 more waited in the same circle."]].concat());
        let batch = ListedMember { is_only_a_batch: true, ..member("83", Some("SET NOCOUNT ON; UPDATE c SET n = ?")) };
        assert_eq!(
            ring(vec![batch, member("84", None)], 0),
            [
                "Session 83 waited in this batch. Which of its statements waited isn't known.",
                "SET NOCOUNT ON; UPDATE c SET n = ?",
                "Session 84 waited too. The text of its statement isn't known.",
            ]
        );
    }

    #[test]
    fn sql_keeps_its_lines_and_a_name_its_quotes() {
        assert_eq!(
            super::lines("CREATE INDEX \"ix\"\r\n    ON orders (note) WHERE note <> 'a\\b';\u{1b}[2J"),
            "CREATE INDEX \"ix\"\n    ON orders (note) WHERE note <> 'a\\b';\\u{1b}[2J"
        );
        assert_eq!(super::text("can't open \"HOST\\SQL01\"\n"), "can't open \"HOST\\SQL01\"\\n");
    }
}
