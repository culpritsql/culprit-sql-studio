//! How SQL Server declares a trouble that its own rows show, without a request that a poll saw.
//!
//! What a case keeps of it is a [`RecordedCase`] beside its rule. A kind that one row shows by itself also is a
//! [`ShownByRow`], and then its line in [`MssqlOriginalCondition`] is all that the captures need.
//!
//! [`MssqlOriginalCondition`]: crate::diagnostic_signal::original::MssqlOriginalCondition

use crate::{dataset::IncidentFamily, facts::MssqlFact};
use culprit_check_kit::{
    declared_incident::{CaseWords, DeclaredIncident},
    incident_limit::{DeclaredTrouble, Extent},
    own_conditions::{ConditionTitle, RecordedMeaning},
};
use culprit_model::i18n::Message;
use culprit_protocol::{diagnostic_revision::Moment, recipes::Trigger};

/// Who has the words for a case.
pub enum RecordedWords<Case> {
    /// The report about the same rows explains it.
    ItsReport {
        /// What the case is called. `None` for the words that every engine shares.
        title: Option<fn() -> Message>,
    },
    Own(CaseWords<Case>),
}

/// Where a trouble that was over at once has its time.
pub enum RecordedAt<Seen> {
    /// Its rule sees it. Only the row of a [`ShownByRow`] is still there when somebody asks.
    InItsRow(fn(&Seen) -> Moment),
    /// It's an entry of the server's log.
    Logged,
}

type SeenBy<Case> = <Case as RecordedCase>::Seen;
pub type RecordedKind<Case> = DeclaredIncident<SeenBy<Case>, RecordedWords<Case>, RecordedAt<SeenBy<Case>>>;

pub trait RecordedCase: Sized + 'static {
    /// What the rule looks at.
    type Seen;
    const KIND: RecordedKind<Self>;
    /// The captures that can hold it, which follow from their dataset. All operational rows are of one family. `None` for
    /// an entry of the server's log, which the host qualifies.
    const FAMILY: Option<IncidentFamily>;

    fn is_valid(&self) -> bool;
    /// To what it happens, so that the next read of it shows the same trouble. `None` if nothing of it can change.
    fn happens_to(&self) -> Option<Vec<&str>>;

    /// The rows of one read that show the same trouble together. `None` if each row is a trouble of its own.
    fn group_namespace(&self) -> Option<&'static str> {
        None
    }
}

/// A kind that one row shows by itself.
pub trait ShownByRow: RecordedCase {
    fn row<Request, Source, Row>(fact: &MssqlFact<Request, Source, Row>) -> Option<&Self::Seen>;
    fn kept(row: &Self::Seen) -> Option<Self>;
    /// Whether the row shows that there is no such trouble any more. A row that can't tell shows nothing.
    fn is_over(row: &Self::Seen) -> bool;
}

/// The case that a row shows, and how far its trouble goes.
pub(crate) fn shown_by<Case: ShownByRow, Request, Source, Row>(
    fact: &MssqlFact<Request, Source, Row>,
) -> Option<(Case, Extent)> {
    let row = Case::row(fact)?;
    let extent = (Case::KIND.shown_by)(row)?;
    Some((Case::kept(row)?, extent))
}

/// Whether the row shows that this kind of trouble is over. `None` if it can't show one, or none of this family.
pub(crate) fn is_over_by<Case: ShownByRow, Request, Source, Row>(
    family: IncidentFamily,
    fact: &MssqlFact<Request, Source, Row>,
) -> Option<bool> {
    if Case::FAMILY != Some(family) {
        return None;
    }
    Case::row(fact).map(Case::is_over)
}

/// Whether a row can show a trouble, and shows that each one is over that it can show.
pub(crate) fn all_over<const KINDS: usize>(kinds: [Option<bool>; KINDS]) -> bool {
    kinds.iter().any(Option::is_some) && kinds.into_iter().flatten().all(|over| over)
}

/// When a row says that this kind of trouble happened. `seen` is the part of it that the rule looks at.
pub(crate) fn moment_in<Case: RecordedCase, Request, Source, Row>(
    fact: &MssqlFact<Request, Source, Row>,
    seen: Option<&Case::Seen>,
) -> Option<Moment> {
    match Case::KIND.over.when()? {
        RecordedAt::InItsRow(moment) => seen.map(moment),
        RecordedAt::Logged => logged_at(fact),
    }
}

/// When the server wrote this entry of its log. `None` for every other row.
pub(crate) fn logged_at<Request, Source, Row>(fact: &MssqlFact<Request, Source, Row>) -> Option<Moment> {
    let MssqlFact::MssqlExtendedEvent(event) = fact else { return None };
    Some(crate::native_failures::extended_events::moment(event))
}

/// What the list of kinds says about each of its cases, whatever its type is.
pub trait KnownRecord {
    /// What its kind says, under the name of its line.
    fn declared(&self, name: &'static str) -> DeclaredTrouble;
    fn family(&self) -> Option<IncidentFamily>;
    fn is_valid(&self) -> bool;
    fn happens_to(&self) -> Option<Vec<&str>>;
    fn group_namespace(&self) -> Option<&'static str>;
    fn title(&self) -> ConditionTitle;
    /// `None` if a report explains it.
    fn meaning(&self) -> Option<RecordedMeaning>;
}

impl<Case: RecordedCase> KnownRecord for Case {
    fn declared(&self, name: &'static str) -> DeclaredTrouble {
        DeclaredTrouble {
            limit: Self::KIND.limit,
            responsible: Self::KIND.responsible,
            trigger: Trigger::Own((name, Self::KIND.asks)),
            over: Self::KIND.over.policy(),
        }
    }

    fn family(&self) -> Option<IncidentFamily> {
        Self::FAMILY
    }

    fn is_valid(&self) -> bool {
        RecordedCase::is_valid(self)
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        RecordedCase::happens_to(self)
    }

    fn group_namespace(&self) -> Option<&'static str> {
        RecordedCase::group_namespace(self)
    }

    fn title(&self) -> ConditionTitle {
        match Self::KIND.words {
            RecordedWords::ItsReport { title: None } => ConditionTitle::Other,
            RecordedWords::ItsReport { title: Some(title) } => ConditionTitle::Own(title()),
            RecordedWords::Own(words) => ConditionTitle::Own((words.title)(self)),
        }
    }

    fn meaning(&self) -> Option<RecordedMeaning> {
        let RecordedWords::Own(words) = Self::KIND.words else { return None };
        Some(RecordedMeaning {
            title: (words.title)(self),
            mechanism: None,
            action: (words.next_step)(self),
            verify: (words.verify)(self),
            beside: Vec::new(),
        })
    }
}

/// Declares the troubles that SQL Server's own rows show: the type that is saved, with one line for each kind. A line
/// names the type with the declaration, which holds what the case keeps. `Variant as Type` is a kind that keeps nothing.
macro_rules! recorded_troubles {
    (
        $(#[$attribute:meta])*
        pub enum $name:ident {
            $($(#[$said:meta])* $variant:ident $(($case:ty))? $(as $empty:path)?),+ $(,)?
        }
        shown by one row {
            $($(#[$row_said:meta])* $row:ident $(($row_case:ty))? $(as $row_empty:path)?),+ $(,)?
        }
    ) => {
        $(#[$attribute])*
        pub enum $name {
            $($(#[$said])* $variant $((#[ts(as = "::culprit_check_kit::declared_incident::Inlined<_>")] $case))?,)+
            $($(#[$row_said])* $row $((#[ts(as = "::culprit_check_kit::declared_incident::Inlined<_>")] $row_case))?),+
        }

        $(const _: () = assert!(
            !matches!(
                <$($case)? $($empty)? as $crate::recorded_troubles::RecordedCase>::KIND.over.when(),
                Some($crate::recorded_troubles::RecordedAt::InItsRow(_))
            ),
            "no single row shows this kind, so none has its time",
        );)+
        $(const _: () = assert!(
            <$($case)? $($empty)? as $crate::recorded_troubles::RecordedCase>::KIND.names.is_empty(),
            "no single row shows this kind, so none can name a part",
        );)+

        impl $name {
            /// What opens a case of each kind, and what the collector asks about it.
            pub const CASES: &'static [::culprit_protocol::recipes::OwnCase] = &[
                $((stringify!($variant), <$($case)? $($empty)? as $crate::recorded_troubles::RecordedCase>::KIND.reads()),)+
                $((stringify!($row), <$($row_case)? $($row_empty)? as $crate::recorded_troubles::RecordedCase>::KIND.reads())),+
            ];

            fn known(&self) -> (&'static str, &dyn $crate::recorded_troubles::KnownRecord) {
                match self {
                    $(Self::$variant $((recorded_troubles!(@bind case $case)))? => (
                        stringify!($variant),
                        $(recorded_troubles!(@bind case $case))? $(&$empty)?
                    ),)+
                    $(Self::$row $((recorded_troubles!(@bind case $row_case)))? => (
                        stringify!($row),
                        $(recorded_troubles!(@bind case $row_case))? $(&$row_empty)?
                    )),+
                }
            }

            /// The first kind that this row shows by itself, and how far its trouble goes.
            pub fn shown_by<Request, Source, Row>(
                fact: &$crate::facts::MssqlFact<Request, Source, Row>,
            ) -> Option<(Self, ::culprit_check_kit::incident_limit::Extent)> {
                $(if let Some((case, extent)) =
                    $crate::recorded_troubles::shown_by::<$($row_case)? $($row_empty)?, _, _, _>(fact)
                {
                    return Some((recorded_troubles!(@case case $row $($row_case)?), extent));
                })+
                None
            }

            /// Whether this row can show such a trouble and shows that there is none any more.
            pub fn is_over_in<Request, Source, Row>(
                family: $crate::dataset::IncidentFamily,
                fact: &$crate::facts::MssqlFact<Request, Source, Row>,
            ) -> bool {
                $crate::recorded_troubles::all_over([
                    $($crate::recorded_troubles::is_over_by::<$($row_case)? $($row_empty)?, _, _, _>(family, fact)),+
                ])
            }

            /// The parts that the row names as responsible for this trouble.
            pub fn names_in<Request, Source, Row>(
                &self,
                fact: &$crate::facts::MssqlFact<Request, Source, Row>,
            ) -> Vec<::culprit_protocol::derived_diagnosis::responsibility::NamedPart> {
                use $crate::recorded_troubles::{RecordedCase, ShownByRow};
                match self {
                    $(Self::$variant { .. } => Vec::new(),)+
                    $(Self::$row { .. } => {
                        let names = <$($row_case)? $($row_empty)? as RecordedCase>::KIND.names;
                        <$($row_case)? $($row_empty)? as ShownByRow>::row(fact)
                            .map(|seen| ::culprit_check_kit::named_parts::named_by(names, seen))
                            .unwrap_or_default()
                    }),+
                }
            }

            /// When the row says that this trouble happened.
            pub fn moment_in<Request, Source, Row>(
                &self,
                fact: &$crate::facts::MssqlFact<Request, Source, Row>,
            ) -> Option<::culprit_protocol::diagnostic_revision::Moment> {
                use $crate::recorded_troubles::{ShownByRow, moment_in};
                match self {
                    $(Self::$variant { .. } => moment_in::<$($case)? $($empty)?, _, _, _>(fact, None),)+
                    $(Self::$row { .. } => moment_in::<$($row_case)? $($row_empty)?, _, _, _>(
                        fact,
                        <$($row_case)? $($row_empty)? as ShownByRow>::row(fact),
                    )),+
                }
            }
        }
    };
    // A name for the one field of a variant, which only the pattern of a variant with a field may have.
    (@bind $name:ident $case:ty) => { $name };
    (@case $name:ident $row:ident $case:ty) => { Self::$row($name) };
    (@case $name:ident $row:ident) => {{ let _ = $name; Self::$row }};
}
pub(crate) use recorded_troubles;
