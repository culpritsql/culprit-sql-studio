//! The reports that only one engine can make.
//!
//! Core prepares what a report is about, the engine computes it from the facts that it recorded itself, and Core writes
//! the result. Core goes through the engine's list and never asks for one certain report.

use crate::{
    preparation::{PreparationSlot, PreparationStep},
    sections::DetailSection,
};
use culprit_model::{
    DatabaseIdentity, GenericSection, Result, SectionHeader, SectionProvenance, ServerInfo, SourceOutcome, UtcInstant,
    disclosure::SqlDisclosure, engine_access::EngineAccess, error_detail::DeliveryProblem, i18n::Message, locate_error,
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

    pub fn database(&self) -> DatabaseIdentity {
        self.server.database_read(self.identity)
    }

    /// Where a section of labels and values comes from. The host adds which scan it was.
    pub fn section_origin(&self) -> Result<SectionProvenance> {
        Ok(SectionProvenance {
            engine: self.server.engine.clone(),
            scan_id: None,
            database: self.identity.cloned(),
            taken_at: UtcInstant::parse(self.taken_at)?,
        })
    }
}

/// Facts that don't hold up. The report says so under the source that they came from.
#[derive(Debug)]
pub struct Refused {
    pub source: String,
    pub reason: Message,
}

/// What an engine makes of a scan for one of its reports. A part that doesn't hold up takes no other part with it.
#[derive(Debug)]
pub struct Explained<Report> {
    /// `None` is a scan that never asked for the report, or one in which no part of it holds up.
    pub report: Option<Report>,
    pub refused: Vec<Refused>,
}

impl<Report> Explained<Report> {
    /// A report with several parts. Without a part that holds up there is no report.
    pub fn parts<Part>(
        parts: impl IntoIterator<Item = Result<Part, Refused>>,
        report: impl FnOnce(Vec<Part>) -> Report,
    ) -> Self {
        let (mut held, mut refused) = (Vec::new(), Vec::new());
        for part in parts {
            match part {
                Ok(part) => held.push(part),
                Err(reason) => refused.push(reason),
            }
        }
        Self { report: (!held.is_empty()).then(|| report(held)), refused }
    }

    pub fn map<Other>(self, other: impl FnOnce(Report) -> Other) -> Explained<Other> {
        Explained { report: self.report.map(other), refused: self.refused }
    }
}

/// A report in one piece. `None` is a scan that never asked for it.
impl<Report> From<Option<Result<Report, Refused>>> for Explained<Report> {
    fn from(explained: Option<Result<Report, Refused>>) -> Self {
        match explained {
            Some(Ok(report)) => Self { report: Some(report), refused: Vec::new() },
            Some(Err(refused)) => Self { report: None, refused: vec![refused] },
            None => Self { report: None, refused: Vec::new() },
        }
    }
}

pub type Explain<Scan, Report> = fn(&ReportContext<'_>, &Scan) -> Explained<Report>;

/// One report of an engine.
pub struct ReportDecl<Scan: 'static, Report: 'static> {
    /// Its place among all sections of a report.
    pub slot: PreparationSlot,
    pub explain: Explain<Scan, Report>,
}

/// An engine's facts, and every report that it makes of a host's scan. The engine says itself what it needs of the scan
/// beside its facts.
pub trait OwnReports<Scan: 'static>: Sized + 'static {
    type Report: OwnReport + 'static;
    const REPORTS: &'static [ReportDecl<Scan, Self::Report>];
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
    /// The name of every report with a form of its own. A name belongs to one report: no other engine and no other
    /// section may take it. A section of labels and values has the name that its declaration gives it.
    fn ids() -> impl Iterator<Item = &'static str>
    where
        Self: Sized;
    /// The report as a section of labels and values, if it is one. The host stores it as such a section, so nobody needs
    /// a type, a text or a screen for it.
    fn into_labels(self) -> Result<Box<GenericSection>, Self>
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
    /// The JSON for a reader with this disclosure, refusing damaged data before serializing a broken body.
    fn try_shown(&self, policy: SqlDisclosure) -> Result<Said<Value>>;
}

/// A section of labels and values brings its header itself, so it is never stored under one of its own.
pub fn no_header_of_its_own() -> Result<SectionHeader> {
    Err(locate_error!(DeliveryProblem::Integrity.error()))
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

/// One report of any engine, over the host's scan.
pub type ReportRun<Scan, Report> = Box<dyn Fn(&ReportContext<'_>, &Scan) -> Explained<Report> + Send + Sync>;

/// Bind the list of the engine whose facts `_fact` lends to the scan and the union of its host.
pub fn bind_reports<Own: OwnReports<Scan>, Scan: 'static, Fact, Report: 'static>(
    _fact: fn(&Fact) -> Option<&Own>,
    report: fn(Own::Report) -> Report,
) -> impl Iterator<Item = PreparationStep<ReportRun<Scan, Report>>> {
    Own::REPORTS.iter().map(move |declared| {
        declared.slot.bind(Box::new(move |context: &ReportContext<'_>, scan: &Scan| {
            (declared.explain)(context, scan).map(report)
        }) as ReportRun<Scan, Report>)
    })
}

/// Declare an engine's reports once: the name, the payload, and who words each of them.
///
/// The payload is a `Box`, or a `Vec` if a scan can hold several captures of the kind. The header is about the whole
/// payload. The text and the JSON are about one report, so a list needs no code of its own. Such a report says in
/// `own_screen` what labels and values can't show.
///
/// Everything else is a section of labels and values. It stands in the second list with its
/// [`GenericDecl`](crate::sections::GenericDecl), which says all there is to say about it.
#[macro_export]
macro_rules! own_reports {
    ($(#[$meta:meta])* $vis:vis enum $reports:ident, kinds $kinds:ident { $(
        $id:ident => $kind:ident($held:ident<$body:ty>) {
            own_screen: $why:literal, header: $header:path, text: $text:path, $($shown_spec:tt)+
        }
    ),+ $(,)? } $(labels { $($label:ident => $decl:path),+ $(,)? })?) => {
        $(#[$meta])*
        #[derive(Clone, Debug, ::serde::Serialize, ::serde::Deserialize, ::ts_rs::TS)]
        #[serde(tag = "kind", content = "body", rename_all = "snake_case", deny_unknown_fields)]
        $vis enum $reports {
            $($kind($held<$body>),)+
            $($($label(Box<::culprit_model::GenericSection>),)+)?
        }

        /// Which report it is, without what it says.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, ::serde::Serialize, ::serde::Deserialize, ::ts_rs::TS)]
        #[serde(rename_all = "snake_case")]
        $vis enum $kinds {
            $($kind,)+
            $($($label,)+)?
        }

        $(const _: &str = $why;)+

        impl $kinds {
            pub const ALL: &'static [Self] = &[$(Self::$kind,)+ $($(Self::$label,)+)?];

            /// The name of the section that holds the report. The kind is written with the same one.
            pub fn id(self) -> &'static str {
                match self {
                    $(Self::$kind => stringify!($id),)+
                    $($(Self::$label => $decl.id,)+)?
                }
            }
        }

        impl $reports {
            /// The sections of labels and values.
            pub const LABELS: &'static [&'static $crate::sections::GenericDecl] = &[$($(&$decl,)+)?];

            pub fn kind(&self) -> $kinds {
                match self {
                    $(Self::$kind(_) => $kinds::$kind,)+
                    $($(Self::$label(_) => $kinds::$label,)+)?
                }
            }

            /// The section with its declaration, if the report is one of labels and values.
            pub fn labels(
                &self,
            ) -> Option<(&'static $crate::sections::GenericDecl, &::culprit_model::GenericSection)> {
                match self {
                    $(Self::$kind(_) => None,)+
                    $($(Self::$label(section) => Some((&$decl, section)),)+)?
                }
            }
        }

        impl $crate::own_reports::OwnReport for $reports {
            fn ids() -> impl Iterator<Item = &'static str> {
                [$(stringify!($id)),+].into_iter()
            }

            fn into_labels(self) -> ::culprit_model::Result<Box<::culprit_model::GenericSection>, Self> {
                match self {
                    $(Self::$kind(_) => Err(self),)+
                    $($(Self::$label(section) => Ok(section),)+)?
                }
            }

            fn id(&self) -> &'static str {
                self.kind().id()
            }

            fn header(
                &self,
                section: $crate::sections::DetailSection<'_>,
            ) -> ::culprit_model::Result<::culprit_model::SectionHeader> {
                match self {
                    $(Self::$kind(body) => $header(body, section),)+
                    $($(Self::$label(_) => $crate::own_reports::no_header_of_its_own(),)+)?
                }
            }

            fn serialize_body<S: ::serde::Serializer>(
                &self,
                serializer: S,
            ) -> ::std::result::Result<S::Ok, S::Error> {
                match self {
                    $(Self::$kind(body) => ::serde::Serialize::serialize(body, serializer),)+
                    $($(Self::$label(section) => ::serde::Serialize::serialize(section, serializer),)+)?
                }
            }

            fn serialize_only<S: ::serde::Serializer>(
                &self,
                serializer: S,
            ) -> ::std::result::Result<S::Ok, S::Error> {
                match self {
                    $(Self::$kind(body) => $crate::own_reports!(@only $held body serializer),)+
                    $($(Self::$label(section) => ::serde::Serialize::serialize(section, serializer),)+)?
                }
            }

            fn text(&self) -> $crate::own_reports::Said<String> {
                match self {
                    $(Self::$kind(body) => $crate::own_reports!(@said $held body, $text),)+
                    $($(Self::$label(section) => {
                        $crate::own_reports::Said::Once($crate::presentation::section::brief_text(section))
                    })+)?
                }
            }

            fn shown(
                &self,
                policy: ::culprit_model::disclosure::SqlDisclosure,
            ) -> $crate::own_reports::Said<::serde_json::Value> {
                match self {
                    $(Self::$kind(body) => $crate::own_reports!(@shown $held body policy { $($shown_spec)+ }),)+
                    $($(Self::$label(section) => {
                        $crate::own_reports::Said::Once($decl.shown(section, Some(policy)))
                    })+)?
                }
            }

            fn try_shown(
                &self,
                policy: ::culprit_model::disclosure::SqlDisclosure,
            ) -> ::culprit_model::Result<$crate::own_reports::Said<::serde_json::Value>> {
                match self {
                    $(Self::$kind(body) => $crate::own_reports!(@try_shown $held body policy { $($shown_spec)+ }),)+
                    $($(Self::$label(section) => {
                        Ok($crate::own_reports::Said::Once($decl.shown(section, Some(policy))))
                    })+)?
                }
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
    (@shown Box $body:ident $policy:ident { shown: $shown:path $(,)? }) => {
        $crate::own_reports::Said::Once($shown($body, $policy))
    };
    (@shown Vec $body:ident $policy:ident { shown: $shown:path $(,)? }) => {
        $crate::own_reports::Said::Each($body.iter().map(|report| $shown(report, $policy)).collect())
    };
    (@shown Box $body:ident $policy:ident { shown: $shown:path, try_shown: $try_shown:path $(,)? }) => {
        {
            let _ = $shown;
            $crate::own_reports::Said::Once($try_shown($body, $policy).unwrap_or(::serde_json::Value::Null))
        }
    };
    (@shown Vec $body:ident $policy:ident { shown: $shown:path, try_shown: $try_shown:path $(,)? }) => {
        {
            let _ = $shown;
            $crate::own_reports::Said::Each(
                $body
                    .iter()
                    .map(|report| $try_shown(report, $policy).unwrap_or(::serde_json::Value::Null))
                    .collect(),
            )
        }
    };
    (@shown Box $body:ident $policy:ident { try_shown: $try_shown:path $(,)? }) => {
        $crate::own_reports::Said::Once($try_shown($body, $policy).unwrap_or(::serde_json::Value::Null))
    };
    (@shown Vec $body:ident $policy:ident { try_shown: $try_shown:path $(,)? }) => {
        $crate::own_reports::Said::Each(
            $body
                .iter()
                .map(|report| $try_shown(report, $policy).unwrap_or(::serde_json::Value::Null))
                .collect(),
        )
    };
    (@try_shown Box $body:ident $policy:ident { shown: $shown:path $(,)? }) => {
        Ok($crate::own_reports::Said::Once($shown($body, $policy)))
    };
    (@try_shown Vec $body:ident $policy:ident { shown: $shown:path $(,)? }) => {
        Ok($crate::own_reports::Said::Each($body.iter().map(|report| $shown(report, $policy)).collect()))
    };
    (@try_shown Box $body:ident $policy:ident { $(shown: $shown:path,)? try_shown: $try_shown:path $(,)? }) => {
        $try_shown($body, $policy).map($crate::own_reports::Said::Once)
    };
    (@try_shown Vec $body:ident $policy:ident { $(shown: $shown:path,)? try_shown: $try_shown:path $(,)? }) => {
        $body
            .iter()
            .map(|report| $try_shown(report, $policy))
            .collect::<::culprit_model::Result<Vec<_>>>()
            .map($crate::own_reports::Said::Each)
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        sections::{GenericDecl, SectionTitle},
        test_support::ScanFixture,
    };
    use culprit_model::{
        EngineRefusal, SectionBody, SectionStatus, SourceId, SourceState, catalog_key, coverage::same_source, message,
    };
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

    fn try_shown(level: &Level, policy: SqlDisclosure) -> Result<Value> {
        if level.metres == 999 {
            return Err(DeliveryProblem::Integrity.error());
        }
        Ok(shown(level, policy))
    }

    crate::own_reports! {
        enum River, kinds RiverKind {
            river => Level(Box<Level>) {
                own_screen: "a map",
                header: no_header,
                text: text,
                shown: shown,
                try_shown: try_shown,
            },
            gauges => Gauges(Vec<Level>) { own_screen: "a list", header: no_header, text: text, shown: shown },
        }
        labels { Locks => LOCKS }
    }

    /// The locks of the river are only labels and values.
    const LOCKS: GenericDecl = GenericDecl {
        id: "river_locks",
        source: "river-locks",
        title: SectionTitle::new(catalog_key!("view.native_failures.cause.unknown.title")),
        invalid: catalog_key!("view.native_failures.cause.unknown.explanation"),
        fields: &[],
    };

    /// Its host's scan: the river, and what each saved read of a gauge said.
    struct Survey {
        metres: Option<u32>,
        gauges: Vec<Option<u32>>,
    }

    /// What it recorded. Its reports need more of the scan than that.
    struct Reading;

    fn dry(source: &str) -> Refused {
        Refused { source: source.into(), reason: message!("view.case.who.lock") }
    }

    fn river(_: &ReportContext<'_>, survey: &Survey) -> Explained<River> {
        let level = survey.metres.map(|metres| if metres == 0 { Err(dry("river")) } else { Ok(Level { metres }) });
        Explained::from(level).map(|level| River::Level(Box::new(level)))
    }

    fn gauges(_: &ReportContext<'_>, survey: &Survey) -> Explained<River> {
        let read = |metres: &Option<u32>| metres.map(|metres| Level { metres }).ok_or_else(|| dry("gauge"));
        Explained::parts(survey.gauges.iter().map(read), River::Gauges)
    }

    impl OwnReports<Survey> for Reading {
        type Report = River;
        const REPORTS: &'static [ReportDecl<Survey, River>] = &[
            ReportDecl { slot: PreparationSlot::new(2), explain: gauges },
            ReportDecl { slot: PreparationSlot::new(1), explain: river },
        ];
    }

    #[test]
    fn a_part_that_does_not_hold_up_is_named_and_takes_no_other_part_with_it() {
        let scan = ScanFixture::healthy().admit();
        let server = &scan.base().fields().server;
        let access = EngineAccess::admitted(scan.engine());
        let context = ReportContext { server, identity: None, taken_at: "", sources: &[], access };
        let runs = crate::preparation::ordered(bind_reports::<_, Survey, _, _>(
            |reading: &Reading| Some(reading),
            |report| report,
        ))
        .unwrap();
        let said = |metres, gauges| {
            let survey = Survey { metres, gauges };
            let told = runs.iter().map(|run| run(&context, &survey));
            told.map(|told| {
                let refused: Vec<_> = told.refused.into_iter().map(|refused| refused.source).collect();
                (told.report.map(|report| report.text().all()), refused)
            })
            .collect::<Vec<_>>()
        };
        let texts = |texts: &[&str]| Some(texts.iter().map(|text| text.to_string()).collect::<Vec<_>>());
        let none = Vec::<String>::new;

        // In the order of their places, not of the list.
        assert_eq!(
            said(Some(3), vec![Some(4), None, Some(5)]),
            [(texts(&["3 m"]), none()), (texts(&["4 m", "5 m"]), vec!["gauge".to_owned()])]
        );
        // Nothing holds up: every reason stands, and no empty report.
        assert_eq!(said(Some(0), vec![None]), [(None, vec!["river".to_owned()]), (None, vec!["gauge".to_owned()])]);
        // Never asked for.
        assert_eq!(said(None, vec![]), [(None, none()), (None, none())]);
    }

    #[test]
    fn a_report_of_a_scan_is_a_list_as_soon_as_a_scan_can_hold_several_captures_of_its_kind() {
        let policy = SqlDisclosure::redacted(ScanFixture::healthy().admit().engine());
        let level = |metres| Level { metres };
        let river = River::Level(Box::new(level(3)));
        let one = River::Gauges(vec![level(3)]);
        let two = River::Gauges(vec![level(3), level(4)]);
        let body = |report| serde_json::to_value(ReportBody(report)).unwrap();
        let hidden = json!({ "metres": null });
        assert_eq!(RiverKind::ALL, [river.kind(), one.kind(), RiverKind::Locks]);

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
            assert_eq!(report.try_shown(policy).unwrap().only().unwrap(), hidden);
        }
        let broken_river = River::Level(Box::new(level(999)));
        assert!(broken_river.try_shown(policy).is_err());
        assert_eq!(broken_river.shown(policy), Said::Once(Value::Null));
        for list in [two, River::Gauges(vec![])] {
            assert!(serde_json::to_value(SavedBody(&list)).is_err());
            assert!(list.shown(policy).only().is_err());
        }
    }

    #[test]
    fn a_report_of_labels_and_values_is_stored_as_such_a_section_under_its_declared_name() {
        let scan = ScanFixture::healthy().admit();
        let server = &scan.base().fields().server;
        let access = EngineAccess::admitted(scan.engine());
        let policy = SqlDisclosure::redacted(scan.engine());
        let outcome = |state| SourceOutcome { source: LOCKS.source_id(), state, reason: None };
        let recorded = [outcome(SourceState::Empty)];
        let context = ReportContext { server, identity: None, taken_at: "2026-10-11T12:00:00Z", sources: &[], access };
        let origin = || context.section_origin().unwrap();
        let open = LOCKS.section(origin(), &recorded[0], Some(0), Vec::new(), SectionBody::default());

        let Explained { report: Some(section), refused } = LOCKS.explained(&context, Ok(Some(open.clone()))) else {
            panic!("the read holds up")
        };
        assert!(refused.is_empty() && *section == open);
        let report = River::Locks(section);
        assert_eq!((report.id(), report.kind()), ("river_locks", RiverKind::Locks));
        assert_eq!(River::LABELS.iter().map(|decl| decl.id).collect::<Vec<_>>(), ["river_locks"]);
        assert!(!River::ids().any(|id| id == LOCKS.id), "nobody may ask for a type of its own");
        assert!(report.header(DetailSection::new(report.id(), origin(), None)).is_err());
        assert_eq!(serde_json::to_value(SavedBody(&report)).unwrap(), json!(open));
        assert_eq!(report.shown(policy).only().unwrap()["entries"], json!({"available": 0, "presented": 0}));
        assert!(report.labels().is_some_and(|(decl, section)| decl.id == LOCKS.id && *section == open));
        assert_eq!(*report.into_labels().unwrap(), open);
        let river = River::Level(Box::new(Level { metres: 3 }));
        assert!(river.labels().is_none() && river.into_labels().is_err());

        // A read that doesn't hold up is refused, and the section stays and says so.
        let broken = LOCKS.explained(&context, Err(EngineRefusal::InvalidSource.into()));
        let [refused] = broken.refused.as_slice() else { panic!("one refusal: {:?}", broken.refused) };
        assert!(same_source(&refused.source, LOCKS.source) && refused.reason == LOCKS.invalid());
        let section = broken.report.unwrap();
        assert_eq!(section.header.status, SectionStatus::Unavailable);
        assert_eq!(section.header.unavailable_reasons[0].message, LOCKS.invalid().into());

        // A scan without a read says how it ended, and nothing if it never asked.
        let ended = |sources: &[SourceOutcome]| {
            let told = LOCKS.explained(&ReportContext { sources, ..context }, Ok(None));
            assert!(told.refused.is_empty());
            told.report.map(|section| section.header.status)
        };
        assert_eq!(ended(&[]), None);
        assert_eq!(ended(&[outcome(SourceState::Unavailable)]), Some(SectionStatus::Unavailable));
        assert_eq!(ended(&recorded), Some(SectionStatus::Unknown), "the rows themselves are missing");
    }
}
