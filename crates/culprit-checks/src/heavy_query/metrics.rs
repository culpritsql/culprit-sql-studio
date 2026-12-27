use super::*;

pub(super) struct Measurement {
    label: Label,
    value: MetricValue,
}

#[derive(Clone, Copy)]
enum Label {
    Key(culprit_model::i18n::CatalogKey<'static>),
    Totals(culprit_model::i18n::CatalogKey<'static>),
    Share(bool),
    ShareOverTotals(bool),
    RunsOverTotals,
    AverageOverTotals,
    Reads(ReadUnit),
    Rows { per_run: f64, runs: f64 },
}

impl Measurement {
    pub(super) fn evidence(&self) -> MetricEvidence {
        MetricEvidence {
            key: match self.label {
                Label::Key(key) => {
                    Some(MetricKey::parse(culprit_model::i18n::catalog_key_text(key)).expect("declared check metric"))
                }
                _ => None,
            },
            value: self.value.clone(),
        }
    }

    pub(super) fn word(&self, cx: &Context<'_>, kind: StatementKind) -> (String, Option<String>) {
        let q = cx.snapshot.workload.as_ref();
        let totals = || q.map(Workload::window_phrase).unwrap_or_default();
        let over = |label, span| t!("common.metric.over", label = label, span = span);
        let share = |slow| {
            if slow { t!("common.metric.share_of_slow_log_time") } else { t!("common.metric.share_of_db_time") }
        };
        match self.label {
            Label::Key(key) | Label::Totals(key) => (culprit_model::i18n::t(key, &[]), None),
            Label::Share(slow) => (share(slow), None),
            Label::ShareOverTotals(slow) => (over(share(slow), totals()), None),
            Label::RunsOverTotals => (over(t!("common.metric.runs_per_day"), totals()), None),
            Label::AverageOverTotals => (over(t!("common.metric.average_duration"), totals()), None),
            Label::Reads(unit) => {
                let label = match unit {
                    ReadUnit::RowsRead => t!("common.metric.rows_read_per_run"),
                    ReadUnit::RowsExamined => t!("common.metric.rows_examined_per_run"),
                    ReadUnit::Pages => t!("common.metric.pages_read_per_run"),
                };
                (label, None)
            }
            Label::Rows { per_run, runs } => {
                let (per_run_label, total_label) =
                    rows_labels(cx.profile, kind).expect("the profile measures these rows");
                if per_run > 0.0 && per_run < 0.05 && runs > 0.0 {
                    let rows = (per_run * runs).round().max(1.0);
                    (
                        total_label,
                        Some(t!(
                            "check.heavy_query.metric.rows_in_runs",
                            rows = format::count(rows),
                            count = rows,
                            runs_n = runs,
                            runs = format::count(runs)
                        )),
                    )
                } else if per_run > 0.0 && per_run < 1.0 {
                    (per_run_label, Some(rows_a_run(per_run)))
                } else {
                    (per_run_label, None)
                }
            }
        }
    }

    pub(super) fn uses_totals_basis(&self) -> bool {
        matches!(self.label, Label::Reads(_) | Label::Rows { .. })
    }
}

pub(super) fn read(
    w: &Workload,
    statement: &Judged<'_>,
    scans: Option<ScanSpan>,
    proof: &QueryProof,
    kind: StatementKind,
    profile: &Profile,
    share: f64,
) -> Vec<Measurement> {
    let q = statement.query;
    let count = |label, value, unit| Measurement { label, value: MetricValue::Number { value, unit } };
    let mut out = Vec::new();
    let slow = w.kind() == Some(WorkloadKind::SlowLog);
    if let Some(s) = scans {
        let beside = !s.is_recent(q);
        out.push(count(Label::Key(key!("common.metric.share_of_db_time_over_scans")), s.share(), Unit::Ratio));
        if beside && s.share_differs(w, q) {
            out.push(count(Label::ShareOverTotals(slow), w.share_of(q.total_time_ms, q), Unit::Ratio));
        }
        let burst = w.cadence(q).is_burst();
        if s.per_day(s.runs) >= 1.0 && !burst {
            out.push(count(
                Label::Totals(key!("common.metric.runs_per_day_over_scans")),
                s.per_day(s.runs),
                Unit::Count,
            ));
        } else {
            out.push(count(Label::Key(key!("common.metric.runs_over_scans")), s.runs, Unit::Count));
        }
        if beside
            && s.runs_differ(w, q)
            && !burst
            && let Some(runs) = w.per_day(q.executions)
        {
            out.push(count(Label::RunsOverTotals, runs, Unit::Count));
        }
        out.push(count(
            Label::Totals(key!("common.metric.average_duration_over_scans")),
            w.statement_mean_ms(q),
            Unit::Ms,
        ));
        if beside && s.mean_differs(q) {
            out.push(count(Label::AverageOverTotals, q.mean_time_ms, Unit::Ms));
        }
    } else {
        out.push(count(Label::Share(slow), share, Unit::Ratio));
        if statement.is_several() || w.per_day_measured(q.executions).is_some() {
            if let Some(runs) = statement.total(|query| w.runs_per_day_of(query)) {
                out.push(count(Label::Key(key!("common.metric.runs_per_day")), runs, Unit::Count));
            } else {
                out.push(count(Label::Key(key!("common.metric.runs")), statement.runs(), Unit::Count));
            }
        }
        let mean = match statement.is_several() {
            true => statement.time_ms() / statement.runs().max(1.0),
            false => w.statement_mean_ms(q),
        };
        out.push(count(Label::Key(key!("common.metric.average_duration")), mean, Unit::Ms));
    }
    if let Some(reads) = q.reads_per_execution() {
        let unit = profile.statement_metrics().reads;
        out.push(count(Label::Reads(unit), reads, if unit == ReadUnit::Pages { Unit::Pages } else { Unit::Rows }));
    }
    if let Some(rows) = q.rows_per_execution()
        && (kind != StatementKind::Write || profile.statement_metrics().write_rows.is_some())
    {
        out.push(count(Label::Rows { per_run: rows, runs: q.executions }, rows, Unit::Rows));
    }
    if let Some(cpu) = statement.total(|query| query.cpu_time_ms).filter(|_| statement.time_ms() > 0.0) {
        let share = (cpu / statement.time_ms()).min(1.0);
        out.push(count(Label::Key(key!("common.metric.cpu_share")), share, Unit::Ratio));
    }
    if let Some((_, _, names)) = proof.write.triggers.as_ref().filter(|_| kind == StatementKind::Write) {
        out.push(Measurement {
            label: Label::Key(key!("check.heavy_query.metric.triggers")),
            value: MetricValue::Text(names.join(", ")),
        });
    }
    out
}
