//! The reports that only one engine can make.
//!
//! Core prepares what a report is about, the engine computes it from the facts that it recorded itself, and Core writes
//! the result. Core goes through the engine's list and never asks for one certain report.

use crate::{
    preparation::{PreparationSlot, PreparationStep},
    sections::DetailSection,
};
use culprit_model::{
    DatabaseIdentity, Result, SectionHeader, ServerInfo, SourceOutcome, disclosure::SqlDisclosure, i18n::Message,
};
use serde::{Serialize, Serializer};
use serde_json::Value;

/// What a report is about, beside the facts its engine recorded: whose server was read, when, and how each read ended.
#[derive(Clone, Copy)]
pub struct ReportContext<'a> {
    pub server: &'a ServerInfo,
    pub identity: Option<&'a DatabaseIdentity>,
    pub taken_at: &'a str,
    pub sources: &'a [SourceOutcome],
}

impl<'a> ReportContext<'a> {
    pub fn source(&self, id: &str) -> Option<&'a SourceOutcome> {
        self.sources.iter().find(|outcome| *outcome.source == *id)
    }
}

/// Facts that don't hold up. The report says so under the source that they came from.
#[derive(Debug)]
pub struct Refused {
    pub source: String,
    pub reason: Message,
}

/// `None` is a scan that never asked for the report.
pub type Explain<Fact, Report> = fn(&ReportContext<'_>, &[&Fact]) -> Option<Result<Report, Refused>>;

/// One report of an engine.
pub struct ReportDecl<Fact: 'static, Report: 'static> {
    /// Its place among all sections of a report.
    pub slot: PreparationSlot,
    pub explain: Explain<Fact, Report>,
}

/// An engine's facts, and every report that a scan can make of them.
pub trait OwnReports: Sized + 'static {
    type Report: OwnReport + 'static;
    const REPORTS: &'static [ReportDecl<Self, Self::Report>];
}

/// What a finished report says of itself. No answer has a default.
pub trait OwnReport {
    /// The name of every report. A name belongs to one report: no other engine and no other section may take it.
    fn ids() -> impl Iterator<Item = &'static str>
    where
        Self: Sized;
    /// Its name in a saved report and in every answer.
    fn id(&self) -> &'static str;
    /// The title, the sources and their coverage. A saved header has to be the same one.
    fn header(&self, section: DetailSection<'_>) -> Result<SectionHeader>;
    fn serialize_body<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>;
    /// The brief text for a person.
    fn text(&self) -> String;
    /// The JSON for a reader with this disclosure.
    fn shown(&self, policy: SqlDisclosure) -> Value;
}

/// A report without its name, for an answer that already names it.
pub struct ReportBody<'a, Report>(pub &'a Report);

impl<Report: OwnReport> Serialize for ReportBody<'_, Report> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.0.serialize_body(serializer)
    }
}

/// One report of any engine, over the host's union of facts.
pub type ReportRun<Fact, Report> =
    Box<dyn Fn(&ReportContext<'_>, &[&Fact]) -> Option<Result<Report, Refused>> + Send + Sync>;

/// Bind an engine's list to the unions of its host.
pub fn bind_reports<Own: OwnReports, Fact: 'static, Report: 'static>(
    own: fn(&Fact) -> Option<&Own>,
    report: fn(Own::Report) -> Report,
) -> impl Iterator<Item = PreparationStep<ReportRun<Fact, Report>>> {
    Own::REPORTS.iter().map(move |declared| {
        declared.slot.bind(Box::new(move |context: &ReportContext<'_>, facts: &[&Fact]| {
            let own: Vec<&Own> = facts.iter().filter_map(|fact| own(fact)).collect();
            Some((declared.explain)(context, &own)?.map(report))
        }) as ReportRun<Fact, Report>)
    })
}

/// Declare an engine's reports once: the name, the payload, and who words each of them.
///
/// A section that is only labels and values is a [`GenericDecl`](crate::sections::GenericDecl) and needs nothing else.
/// One that shows more says in `own_screen` what labels and values can't show.
#[macro_export]
macro_rules! own_reports {
    ($(#[$meta:meta])* $vis:vis enum $reports:ident, kinds $kinds:ident { $(
        $id:ident => $kind:ident($body:ty) {
            own_screen: $why:literal, header: $header:path, text: $text:path, shown: $shown:path $(,)?
        }
    ),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Debug, ::serde::Serialize, ::serde::Deserialize, ::ts_rs::TS)]
        #[serde(tag = "kind", content = "body", rename_all = "snake_case", deny_unknown_fields)]
        $vis enum $reports {
            $($kind($body),)+
        }

        /// Which report it is, without what it says.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize, ::ts_rs::TS)]
        #[serde(rename_all = "snake_case")]
        $vis enum $kinds {
            $($kind,)+
        }

        $(const _: &str = $why;)+

        impl $kinds {
            pub const ALL: &'static [Self] = &[$(Self::$kind),+];
        }

        impl $reports {
            pub fn kind(&self) -> $kinds {
                match self { $(Self::$kind(_) => $kinds::$kind,)+ }
            }
        }

        impl $crate::own_reports::OwnReport for $reports {
            fn ids() -> impl Iterator<Item = &'static str> {
                [$(stringify!($id)),+].into_iter()
            }

            fn id(&self) -> &'static str {
                match self { $(Self::$kind(_) => stringify!($id),)+ }
            }

            fn header(
                &self,
                section: $crate::sections::DetailSection<'_>,
            ) -> ::culprit_model::Result<::culprit_model::SectionHeader> {
                match self { $(Self::$kind(body) => $header(body, section),)+ }
            }

            fn serialize_body<S: ::serde::Serializer>(
                &self,
                serializer: S,
            ) -> ::std::result::Result<S::Ok, S::Error> {
                match self { $(Self::$kind(body) => ::serde::Serialize::serialize(body, serializer),)+ }
            }

            fn text(&self) -> String {
                match self { $(Self::$kind(body) => $text(body),)+ }
            }

            fn shown(&self, policy: ::culprit_model::disclosure::SqlDisclosure) -> ::serde_json::Value {
                match self { $(Self::$kind(body) => $shown(body, policy),)+ }
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::ScanFixture;
    use culprit_model::{SourceId, SourceState};

    #[test]
    fn a_report_learns_how_its_own_source_ended() {
        let scan = ScanFixture::healthy().admit();
        let outcome = |name: &str, state| SourceOutcome { source: SourceId::parse(name).unwrap(), state, reason: None };
        let sources = [outcome("first", SourceState::Collected), outcome("second", SourceState::Partial)];
        let server = &scan.base().fields().server;
        let context = ReportContext { server, identity: None, taken_at: "", sources: &sources };
        let state = |id| context.source(id).map(|outcome| outcome.state);
        assert_eq!(state("first"), Some(SourceState::Collected));
        assert_eq!(state("second"), Some(SourceState::Partial));
        assert_eq!(state("third"), None);
    }
}
