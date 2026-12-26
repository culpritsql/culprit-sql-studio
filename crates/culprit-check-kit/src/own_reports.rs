//! The reports that only one engine can make.
//!
//! Core prepares what a report is about, the engine computes it from the facts that it recorded itself, and Core writes
//! the result. Core goes through the engine's list and never asks for one certain report.

use crate::{
    preparation::{PreparationSlot, PreparationStep},
    sections::DetailSection,
};
use culprit_model::{
    DatabaseIdentity, Result, SectionHeader, ServerInfo, SourceOutcome, disclosure::SqlDisclosure,
    engine_access::EngineAccess, error_detail::DeliveryProblem, i18n::Message, locate_error,
};
use serde::{Serialize, Serializer, ser::Error};
use serde_json::Value;

/// What a report is about, beside the facts its engine recorded: whose server was read, when, and how each read ended.
#[derive(Clone, Copy)]
pub struct ReportContext<'a> {
    pub server: &'a ServerInfo,
    pub identity: Option<&'a DatabaseIdentity>,
    pub taken_at: &'a str,
    pub sources: &'a [SourceOutcome],
    pub access: EngineAccess,
}

impl<'a> ReportContext<'a> {
    pub fn source(&self, id: &str) -> Option<&'a SourceOutcome> {
        self.sources.iter().find(|outcome| *outcome.source == *id)
    }

    /// The database that was read. Without a known place it only has its name.
    pub fn database(&self) -> DatabaseIdentity {
        self.identity.cloned().unwrap_or_else(|| self.server.unplaced_database())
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

/// What a report says about the captures behind it.
#[derive(Clone, Debug, PartialEq)]
pub enum Said<T> {
    Once(T),
    /// A scan can hold several captures of one kind. This says something about each, in the order of the scan.
    Each(Vec<T>),
}

/// One saved capture has exactly one report. A list with none or with several belongs to a scan.
pub fn only<T>(reports: impl IntoIterator<Item = T>) -> Result<T> {
    let mut reports = reports.into_iter();
    let (Some(report), None) = (reports.next(), reports.next()) else {
        return Err(locate_error!(DeliveryProblem::Integrity.error()));
    };
    Ok(report)
}

impl<T> Said<T> {
    /// For one saved capture.
    pub fn only(self) -> Result<T> {
        only(self.all())
    }

    pub fn all(self) -> Vec<T> {
        match self {
            Self::Once(said) => vec![said],
            Self::Each(said) => said,
        }
    }
}

impl From<Said<Value>> for Value {
    fn from(said: Said<Value>) -> Self {
        match said {
            Said::Once(value) => value,
            Said::Each(values) => Self::Array(values),
        }
    }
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
    /// The body for one saved capture. A list with none or with several is refused.
    fn serialize_only<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>;
    /// The brief text for a person.
    fn text(&self) -> Said<String>;
    /// The JSON for a reader with this disclosure.
    fn shown(&self, policy: SqlDisclosure) -> Said<Value>;
}

/// The only one of a list, for [`own_reports!`](crate::own_reports!).
pub fn serialize_only<S: Serializer>(list: &[impl Serialize], serializer: S) -> std::result::Result<S::Ok, S::Error> {
    only(list).map_err(S::Error::custom)?.serialize(serializer)
}

/// A scan's report without its name, for an answer that already names it.
pub struct ReportBody<'a, Report>(pub &'a Report);

/// The same for the report of one saved capture.
pub struct SavedBody<'a, Report>(pub &'a Report);

impl<Report: OwnReport> Serialize for ReportBody<'_, Report> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.0.serialize_body(serializer)
    }
}

impl<Report: OwnReport> Serialize for SavedBody<'_, Report> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        self.0.serialize_only(serializer)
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
/// The payload is a `Box`, or a `Vec` if a scan can hold several captures of the kind. The header is about the whole
/// payload. The text and the JSON are about one report, so a list needs no code of its own.
///
/// A section that is only labels and values is a [`GenericDecl`](crate::sections::GenericDecl) and needs nothing else.
/// One that shows more says in `own_screen` what labels and values can't show.
#[macro_export]
macro_rules! own_reports {
    ($(#[$meta:meta])* $vis:vis enum $reports:ident, kinds $kinds:ident { $(
        $id:ident => $kind:ident($held:ident<$body:ty>) {
            own_screen: $why:literal, header: $header:path, text: $text:path, shown: $shown:path $(,)?
        }
    ),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Debug, ::serde::Serialize, ::serde::Deserialize, ::ts_rs::TS)]
        #[serde(tag = "kind", content = "body", rename_all = "snake_case", deny_unknown_fields)]
        $vis enum $reports {
            $($kind($held<$body>),)+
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

            fn serialize_only<S: ::serde::Serializer>(
                &self,
                serializer: S,
            ) -> ::std::result::Result<S::Ok, S::Error> {
                match self { $(Self::$kind(body) => $crate::own_reports!(@only $held body serializer),)+ }
            }

            fn text(&self) -> $crate::own_reports::Said<String> {
                match self { $(Self::$kind(body) => $crate::own_reports!(@said $held body, $text),)+ }
            }

            fn shown(
                &self,
                policy: ::culprit_model::disclosure::SqlDisclosure,
            ) -> $crate::own_reports::Said<::serde_json::Value> {
                match self { $(Self::$kind(body) => $crate::own_reports!(@said $held body, $shown, policy),)+ }
            }
        }
    };
    (@only Box $body:ident $serializer:ident) => { ::serde::Serialize::serialize($body, $serializer) };
    (@only Vec $body:ident $serializer:ident) => { $crate::own_reports::serialize_only($body, $serializer) };
    (@said Box $body:ident, $say:path $(, $policy:ident)?) => {
        $crate::own_reports::Said::Once($say($body $(, $policy)?))
    };
    (@said Vec $body:ident, $say:path $(, $policy:ident)?) => {
        $crate::own_reports::Said::Each($body.iter().map(|report| $say(report $(, $policy)?)).collect())
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::ScanFixture;
    use culprit_model::{SourceId, SourceState};
    use serde_json::json;

    #[test]
    fn a_report_learns_how_its_own_source_ended() {
        let scan = ScanFixture::healthy().admit();
        let outcome = |name: &str, state| SourceOutcome { source: SourceId::parse(name).unwrap(), state, reason: None };
        let sources = [outcome("first", SourceState::Collected), outcome("second", SourceState::Partial)];
        let server = &scan.base().fields().server;
        let access = EngineAccess::admitted(scan.engine());
        let context = ReportContext { server, identity: None, taken_at: "", sources: &sources, access };
        let state = |id| context.source(id).map(|outcome| outcome.state);
        assert_eq!(state("first"), Some(SourceState::Collected));
        assert_eq!(state("second"), Some(SourceState::Partial));
        assert_eq!(state("third"), None);

        let unplaced = context.database();
        assert_eq!((&unplaced.engine, &unplaced.database), (&server.engine, &server.database));
        assert!(!unplaced.comparison(&unplaced).allows_comparison());
        let placed = DatabaseIdentity::server(server.engine.clone(), &server.database, "fixture.invalid", 1000, None);
        assert_eq!(ReportContext { identity: Some(&placed), ..context }.database(), placed);
    }

    /// An engine that doesn't exist: one report about a whole river, and one for each saved read of a gauge.
    #[derive(Clone, Debug, Serialize, serde::Deserialize, ts_rs::TS)]
    pub struct Level {
        metres: u32,
    }

    fn no_header<Body: ?Sized>(_: &Body, _: DetailSection<'_>) -> Result<SectionHeader> {
        unreachable!("this test asks for no header")
    }

    fn text(level: &Level) -> String {
        format!("{} m", level.metres)
    }

    fn shown(level: &Level, policy: SqlDisclosure) -> Value {
        json!({ "metres": policy.allows_original().then_some(level.metres) })
    }

    crate::own_reports! {
        enum River, kinds RiverKind {
            river => River(Box<Level>) { own_screen: "a map", header: no_header, text: text, shown: shown },
            gauges => Gauges(Vec<Level>) { own_screen: "a list", header: no_header, text: text, shown: shown },
        }
    }

    #[test]
    fn a_report_of_a_scan_is_a_list_as_soon_as_a_scan_can_hold_several_captures_of_its_kind() {
        let policy = SqlDisclosure::redacted(ScanFixture::healthy().admit().engine());
        let level = |metres| Level { metres };
        let river = River::River(Box::new(level(3)));
        let one = River::Gauges(vec![level(3)]);
        let two = River::Gauges(vec![level(3), level(4)]);
        let body = |report| serde_json::to_value(ReportBody(report)).unwrap();
        let hidden = json!({ "metres": null });
        assert_eq!(RiverKind::ALL, [river.kind(), one.kind()]);

        assert_eq!((body(&river), body(&one)), (json!({ "metres": 3 }), json!([{ "metres": 3 }])));
        assert_eq!(
            (Value::from(river.shown(policy)), Value::from(one.shown(policy))),
            (hidden.clone(), json!([hidden]))
        );
        assert_eq!((river.text().all(), two.text().all()), (vec!["3 m".into()], vec!["3 m".into(), "4 m".into()]));

        // One saved capture shows the same object, whichever of the two its report is.
        for report in [&river, &one] {
            assert_eq!(serde_json::to_value(SavedBody(report)).unwrap(), json!({ "metres": 3 }));
            assert_eq!(report.shown(policy).only().unwrap(), hidden);
        }
        for list in [two, River::Gauges(vec![])] {
            assert!(serde_json::to_value(SavedBody(&list)).is_err());
            assert!(list.shown(policy).only().is_err());
        }
    }
}
