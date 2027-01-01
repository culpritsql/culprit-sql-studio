//! Native request-work counters and presentation over a qualified point.

use culprit_model::Counter;
use culprit_model::{i18n::ReportText, message};
pub mod copy;

use crate::facts::PostgresFact;
use culprit_check_kit::request_work::{OwnRequestWork, RequestWorkDetails, RequestWorkGuidance, counter_metrics};
use culprit_model::{ActivityKey, ActivityScopeBasis, Metric, NativeIdentity, format, key};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum PostgresCopyCommand {
    From,
    To,
}

impl PostgresCopyCommand {
    pub fn from_native(value: &str) -> Option<Self> {
        match value {
            "COPY FROM" => Some(Self::From),
            "COPY TO" => Some(Self::To),
            _ => None,
        }
    }

    pub fn as_native(self) -> &'static str {
        match self {
            Self::From => "COPY FROM",
            Self::To => "COPY TO",
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum PostgresCopyIo {
    File,
    Program,
    Pipe,
    Callback,
}

impl PostgresCopyIo {
    pub fn from_native(value: &str) -> Option<Self> {
        match value {
            "FILE" => Some(Self::File),
            "PROGRAM" => Some(Self::Program),
            "PIPE" => Some(Self::Pipe),
            "CALLBACK" => Some(Self::Callback),
            _ => None,
        }
    }

    pub fn as_native(self) -> &'static str {
        match self {
            Self::File => "FILE",
            Self::Program => "PROGRAM",
            Self::Pipe => "PIPE",
            Self::Callback => "CALLBACK",
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PostgresCopyProgress {
    pub database_oid: String,
    /// Native zero denotes COPY from a SELECT query, not an unknown table identity.
    pub relation_oid: String,
    pub command: PostgresCopyCommand,
    pub io_type: PostgresCopyIo,
    pub bytes_processed: Option<Counter>,
    /// Native zero means unavailable and never establishes a completion denominator.
    pub bytes_total: Option<Counter>,
    pub tuples_processed: Option<Counter>,
    pub tuples_excluded: Option<Counter>,
    /// Absent on versions without the native counter; zero is retained only when reported.
    pub tuples_skipped: Option<Counter>,
}

impl PostgresCopyProgress {
    pub fn is_valid(&self) -> bool {
        fn oid(value: &str, nonzero: bool) -> bool {
            value
                .parse::<u32>()
                .is_ok_and(|value_number| (!nonzero || value_number != 0) && value_number.to_string() == value)
        }
        oid(&self.database_oid, true)
            && oid(&self.relation_oid, false)
            && (self.relation_oid != "0" || self.command == PostgresCopyCommand::To)
            && (self.command != PostgresCopyCommand::To || self.bytes_total.is_none_or(|bytes| bytes.get() == 0))
            && [
                self.bytes_processed,
                self.bytes_total,
                self.tuples_processed,
                self.tuples_excluded,
                self.tuples_skipped,
            ]
            .into_iter()
            .flatten()
            .all(|value| i64::try_from(value.get()).is_ok())
    }
}

impl<Row, Focus, Actor, Original, Conflicts, Replay> OwnRequestWork
    for PostgresFact<Row, Focus, Actor, Original, Conflicts, Replay>
{
    const ONLY: Option<&'static str> = Some("COPY");

    fn request_source() -> &'static str {
        copy::COPY_SOURCE
    }

    fn identifies_request(actor: &ActivityKey, scope: ActivityScopeBasis, statement: &NativeIdentity) -> bool {
        copy::matches_identity(actor, scope, statement)
    }

    fn request_guidance(_: &[&Self]) -> RequestWorkGuidance {
        let mut guidance = RequestWorkGuidance::new(message!("view.current_request_work.copy.summary.not_observed"));
        guidance.scope = vec![
            ReportText::from(message!("view.current_request_work.copy.limit.total")),
            ReportText::from(message!("view.current_request_work.copy.limit.counters")),
            ReportText::from(message!("view.current_request_work.copy.limit.scope")),
        ];
        guidance
    }
}

impl culprit_check_kit::request_work::ExplainRequestWork for copy::PostgresCopyWorkObservation {
    fn explain_request_work(&self) -> RequestWorkDetails {
        let progress = &self.progress;
        let mut metrics = vec![
            Metric::said_text(key!("view.current_request_work.copy.metric.command"), progress.command.as_native()),
            Metric::said_text(key!("view.current_request_work.copy.metric.io"), progress.io_type.as_native()),
            Metric::said_text(
                key!("view.current_request_work.copy.metric.database_oid"),
                format::digits(progress.database_oid.clone()),
            ),
            Metric::said_text(
                key!("view.current_request_work.copy.metric.relation_oid"),
                format::digits(progress.relation_oid.clone()),
            ),
        ];
        metrics.extend(counter_metrics([
            (key!("view.current_request_work.copy.metric.bytes_processed"), progress.bytes_processed),
            (key!("view.current_request_work.copy.metric.bytes_total"), progress.bytes_total),
            (key!("view.current_request_work.copy.metric.tuples_processed"), progress.tuples_processed),
            (key!("view.current_request_work.copy.metric.tuples_excluded"), progress.tuples_excluded),
            (key!("view.current_request_work.copy.metric.tuples_skipped"), progress.tuples_skipped),
        ]));
        let explanation = if progress.relation_oid == "0" {
            ReportText::from(message!("view.current_request_work.copy.entry.query"))
        } else {
            ReportText::from(message!("view.current_request_work.copy.entry.table"))
        };
        RequestWorkDetails {
            title: None,
            explanation,
            metrics,
            investigation: ReportText::from(message!("view.current_request_work.copy.investigate")),
            verify: ReportText::from(message!("view.current_request_work.copy.verify")),
        }
    }
}

pub mod acquisition;

pub mod progress;
