//! The scope admitted for a read is independent of historical execution populations.
use super::{ReadPolicy, ReadQuestion, SameAs, WithoutStart};
use crate::{
    CollectionSubject, CollectionTarget, LocalResourceReadScope, NativeReadContext, SharedResourceReadScope,
    SourcePartition, capture_id,
    collector_fleet::{DiagnosticAnalysisIssue, MissingIdentity},
    invalid_page,
};
use culprit_model::{Result, SharedResourceKind, UtcInstant, coverage::HiddenStart};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Where a question can be asked. The engine declares it with the question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadAuthority {
    /// In the database of the original row, on the server that it was read on.
    Local,
    /// On the node that the original row was read on. The engine's clusters write on every node, so none has a role. With
    /// every other authority, a role that isn't recorded keeps the question from going out.
    Node,
    /// There too, or on a whole server or a pool of these kinds, if the original row is about one.
    LocalOrShared(&'static [SharedResourceKind]),
    /// In the database of the original row, if it takes no writes. On a whole server, whose databases can have different
    /// roles, the answer has to name the role of the one that it's about.
    ReadableSecondary,
}

impl ReadAuthority {
    fn covers(self, kind: SharedResourceKind) -> bool {
        match self {
            Self::Local | Self::Node => false,
            Self::LocalOrShared(kinds) => kinds.contains(&kind),
            Self::ReadableSecondary => kind == SharedResourceKind::Instance,
        }
    }
}

/// Closed native authority choices. Adding a question never weakens another family's identity requirement.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "scope", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum SourceReadExecutionScope {
    Local(LocalResourceReadScope),
    Shared(SharedResourceReadScope),
}
impl From<LocalResourceReadScope> for SourceReadExecutionScope {
    fn from(scope: LocalResourceReadScope) -> Self {
        Self::Local(scope)
    }
}
impl SourceReadExecutionScope {
    pub fn supports_target(question: impl ReadQuestion, target: &CollectionTarget) -> bool {
        question.accepts_engine(&target.engine())
            && match target {
                CollectionTarget::Database(_) => true,
                CollectionTarget::Shared(resource) => question.policy().authority.covers(resource.kind),
                CollectionTarget::ConfiguredConnection(_) => false,
            }
    }

    /// Why [`Self::from_context`] refuses: a part that isn't recorded, or a server in a state the question excludes.
    pub fn refusal(question: impl ReadQuestion, context: &NativeReadContext) -> DiagnosticAnalysisIssue {
        if !Self::supports_target(question, &context.target) {
            return DiagnosticAnalysisIssue::Unsupported;
        }
        // A question can do without the start of a server that hides it, so that is never the reason.
        let of_server = context.partition.missing_part().filter(|part| *part != MissingIdentity::Epoch);
        let has_role = question.policy().authority != ReadAuthority::Node;
        match of_server.or_else(|| context.missing_role().filter(|_| has_role)) {
            Some(part) => DiagnosticAnalysisIssue::MissingNativeIdentity { part },
            None => DiagnosticAnalysisIssue::SourceChanged,
        }
    }

    pub fn from_context(question: impl ReadQuestion, context: &NativeReadContext) -> Result<Self> {
        if !Self::supports_target(question, &context.target) {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        Self::under(question.policy(), context)
    }

    /// The scope of a read that ran, for an engine that knows what its own question needs.
    pub fn under(policy: ReadPolicy, context: &NativeReadContext) -> Result<Self> {
        Self::at(policy.authority, policy.needs_same, context)
    }

    /// Where such a question can be asked, if that is where this read ran.
    pub fn at(authority: ReadAuthority, needs_same: SameAs, context: &NativeReadContext) -> Result<Self> {
        match (authority, &context.target) {
            (_, CollectionTarget::Shared(resource)) if authority.covers(resource.kind) => {
                SharedResourceReadScope::for_question(needs_same, context).map(Self::Shared)
            }
            (ReadAuthority::ReadableSecondary, _) if context.database_writable != Some(false) => {
                Err(culprit_model::locate_error!(invalid_page()))
            }
            (ReadAuthority::Node, _) => LocalResourceReadScope::of_a_node(needs_same, context).map(Self::Local),
            _ => LocalResourceReadScope::for_question(needs_same, context).map(Self::Local),
        }
    }

    /// The same place for a question about a report that showed the trouble at this time. An answer of a server that hides
    /// its start has to show that it was already running then. `before` is why the question has no answer so far.
    pub fn since(mut self, report: &UtcInstant, before: Option<&DiagnosticAnalysisIssue>) -> Self {
        match &mut self {
            Self::Local(scope) => WithoutStart::since(&mut scope.without_start, report, before),
            Self::Shared(scope) => WithoutStart::since(&mut scope.without_start, report, before),
        }
        self
    }

    /// Whether the question is about this look at the trouble or an earlier one, on a server that hides its start.
    pub fn asks_about_no_later_look(&self, seen_at: &UtcInstant) -> bool {
        matches!(self.without_start(), Some(WithoutStart::SameRun { at, .. }) if at <= seen_at)
    }

    fn without_start(&self) -> Option<&WithoutStart> {
        match self {
            Self::Local(scope) => scope.without_start.as_ref(),
            Self::Shared(scope) => scope.without_start.as_ref(),
        }
    }
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Local(scope) => scope.is_valid(),
            Self::Shared(scope) => scope.is_valid(),
        }
    }
    pub fn accepts_question(&self, question: impl ReadQuestion) -> bool {
        self.is_valid()
            && WithoutStart::allows(self.without_start(), question.policy().needs_same)
            && question.accepts_engine(match self {
                Self::Local(scope) => &scope.target.engine,
                Self::Shared(scope) => &scope.target.engine,
            })
            && match (self, question.policy().authority) {
                (Self::Local(_), ReadAuthority::ReadableSecondary) => self.database_writable() == Some(false),
                (Self::Local(_), ReadAuthority::Node) => self.database_writable().is_none(),
                (Self::Local(_), ReadAuthority::Local | ReadAuthority::LocalOrShared(_)) => {
                    self.database_writable().is_some()
                }
                (Self::Shared(scope), authority) => authority.covers(scope.target.kind),
            }
    }
    pub fn local(&self) -> Option<&LocalResourceReadScope> {
        match self {
            Self::Local(scope) => Some(scope),
            Self::Shared(_) => None,
        }
    }
    pub fn target(&self) -> CollectionTarget {
        match self {
            Self::Local(scope) => CollectionTarget::Database(scope.target.clone()),
            Self::Shared(scope) => CollectionTarget::Shared(scope.target.clone()),
        }
    }
    pub fn subject(&self) -> CollectionSubject {
        match self {
            Self::Local(_) => CollectionSubject::Database,
            Self::Shared(scope) => CollectionSubject::Shared { resource: scope.target.clone() },
        }
    }
    pub fn partition(&self) -> &SourcePartition {
        match self {
            Self::Local(scope) => &scope.partition,
            Self::Shared(scope) => &scope.partition,
        }
    }
    pub fn database_writable(&self) -> Option<bool> {
        match self {
            Self::Local(scope) => scope.database_writable,
            Self::Shared(_) => None,
        }
    }
    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        capture_id(&("source-read-execution-scope-v1", self))
    }
    /// See [`LocalResourceReadScope::is_place_of`].
    pub fn is_place_of(&self, context: &NativeReadContext) -> bool {
        match self {
            Self::Local(scope) => scope.is_place_of(context),
            Self::Shared(scope) => scope.is_place_of(context),
        }
    }
    /// Whether this read, which said this about its start, can answer the question.
    pub fn accepts_answer(&self, context: &NativeReadContext, start: Option<&HiddenStart>) -> bool {
        self.check_answer(context, start).is_ok()
    }
    /// The same, and why it can't.
    pub fn check_answer(&self, context: &NativeReadContext, start: Option<&HiddenStart>) -> Result<()> {
        match self {
            Self::Local(scope) => scope.check_answer(context, start),
            Self::Shared(scope) => scope.check_answer(context, start),
        }
    }
    pub fn matches_original_context(&self, context: &NativeReadContext) -> bool {
        match self {
            Self::Local(scope) => scope.matches_original_context(context),
            Self::Shared(scope) => scope.is_place_of(context),
        }
    }
    pub fn matches_target(&self, target: &CollectionTarget) -> bool {
        self.is_valid() && self.target().same_resource(target)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::CollectionStop;
    use crate::source_read::{QuestionDefinition, ReadPolicy, ReadSource, SnapshotQuestion, SnapshotRows};
    use culprit_model::{
        DatabaseIdentity, EngineId, ErrorCode, NativeIdentity, SharedResourceIdentity, UnplacedAnswer,
        error::SourceRefusal,
    };

    const ENGINE: EngineId = EngineId::from_static("primary");

    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Question(ReadAuthority, SameAs);
    type Scope = SourceReadExecutionScope;

    impl ReadQuestion for Question {
        type Dataset = ();
        fn admission_owner(&self) -> Option<EngineId> {
            Some(ENGINE)
        }
        fn contract(self) -> QuestionDefinition<()> {
            let policy = ReadPolicy {
                order: 0,
                authority: self.0,
                needs_same: self.1,
                source: ReadSource::Collection,
                needs_live_episode: false,
                prompt: None,
                missing_right: None,
                without_answer: |why| why,
            };
            QuestionDefinition::Snapshot(SnapshotQuestion { policy, dataset: (), rows: SnapshotRows::Unscoped })
        }
        fn admit_before(self) -> Option<Self> {
            None
        }
    }

    pub(crate) fn server(incarnation: Option<&str>, epoch: Option<&str>, writable: bool) -> NativeReadContext {
        let mut database = DatabaseIdentity::server(ENGINE, "orders", "fixture.invalid", 5432, None);
        database.incarnation = incarnation.map(String::from);
        let member = SharedResourceIdentity {
            engine: ENGINE,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("cluster"),
            native: NativeIdentity::new("member"),
        };
        NativeReadContext {
            target: database.into(),
            partition: SourcePartition::InstanceLocal { member: Some(member), epoch: epoch.map(String::from) },
            observed_from: "2026-11-15T12:00:00Z".into(),
            observed_until: "2026-11-15T12:00:01Z".into(),
            database_writable: Some(writable),
        }
    }

    /// A failover can change the role of a database and leave its server and the process as they were.
    #[test]
    fn a_question_from_before_a_failover_is_not_answered_in_the_other_role() {
        let anywhere = ReadAuthority::LocalOrShared(&[SharedResourceKind::Instance]);
        for authority in [ReadAuthority::Local, anywhere, ReadAuthority::ReadableSecondary] {
            let now = server(None, Some("started"), false);
            let scope = Scope::from_context(Question(authority, SameAs::Run), &now).unwrap();
            for (role, asked, answered) in [(Some(false), true, true), (Some(true), false, false), (None, true, false)]
            {
                let context = NativeReadContext { database_writable: role, ..now.clone() };
                assert_eq!(scope.matches_original_context(&context), asked, "{authority:?} {role:?}");
                assert_eq!(scope.accepts_answer(&context, None), answered, "{authority:?} {role:?}");
            }
        }
    }

    /// A copy on SQL Server's service is a node too, so the kind of the member can't say whether there is a role.
    #[test]
    fn only_a_question_whose_engine_declares_that_there_is_no_role_goes_out_without_one() {
        use crate::collector_fleet::MissingIdentity::Role;
        let read = |kind, database_writable| {
            let mut read = NativeReadContext { database_writable, ..server(None, Some("started"), true) };
            let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut read.partition else { panic!() };
            member.kind = kind;
            read
        };
        let (node, instance) = (SharedResourceKind::Node, SharedResourceKind::Instance);
        let (own, silent) = (Question(ReadAuthority::Node, SameAs::Run), read(node, None));
        let scope = Scope::from_context(own, &silent).unwrap();
        assert!(
            scope.accepts_question(own) && scope.accepts_answer(&silent, None) && scope.database_writable().is_none()
        );
        assert!(!scope.is_place_of(&read(node, Some(true))), "it says something else of itself now");
        for other in [read(node, Some(true)), read(instance, None), read(instance, Some(true))] {
            assert!(Scope::from_context(own, &other).is_err(), "{other:?}");
        }

        let unknown = DiagnosticAnalysisIssue::MissingNativeIdentity { part: Role };
        let anywhere = ReadAuthority::LocalOrShared(&[SharedResourceKind::Instance]);
        for question in [ReadAuthority::Local, anywhere, ReadAuthority::ReadableSecondary] {
            let question = Question(question, SameAs::Run);
            assert!(!scope.accepts_question(question), "{:?}", question.0);
            for silent in [read(node, None), read(instance, None)] {
                assert!(Scope::from_context(question, &silent).is_err(), "{:?} {silent:?}", question.0);
                assert_eq!(Scope::refusal(question, &silent), unknown);
            }
            let known = Scope::from_context(question, &read(node, Some(false))).unwrap();
            assert!(known.accepts_question(question) && !known.accepts_question(own));
        }
    }

    /// What a database keeps needs no name of a server, because one server alone takes its writes. A copy has to name itself.
    #[test]
    fn a_place_without_a_server_needs_the_id_of_a_database_that_takes_writes() {
        let mut read = server(Some("id"), None, true);
        read.partition = SourcePartition::Target;
        let of_the_database = LocalResourceReadScope::for_question(SameAs::Database, &read).unwrap();
        for writable in [None, Some(false)] {
            assert!(!LocalResourceReadScope { database_writable: writable, ..of_the_database.clone() }.is_valid());
        }
        let mut nameless = of_the_database;
        nameless.target.incarnation = None;
        assert!(!nameless.is_valid());
        let named = server(None, Some("started"), false);
        assert!(LocalResourceReadScope::for_question(SameAs::Run, &named).unwrap().is_valid());
        let backwards = NativeReadContext { observed_until: "2026-11-15T11:59:59Z".into(), ..named };
        assert!(LocalResourceReadScope::for_question(SameAs::Run, &backwards).is_err());
    }

    /// The database of an ordinary server has no identity of its own. The server and its start identify it.
    #[test]
    fn a_question_goes_to_a_database_with_and_without_an_identity_of_its_own() {
        let (local, secondary) =
            (Question(ReadAuthority::Local, SameAs::Run), Question(ReadAuthority::ReadableSecondary, SameAs::Run));
        for incarnation in [None, Some("id")] {
            assert!(Scope::from_context(local, &server(incarnation, Some("started"), true)).is_ok());
            assert!(Scope::from_context(local, &server(incarnation, None, true)).is_ok(), "it hides its start");
            let writable = server(incarnation, Some("started"), true);
            assert_eq!(Scope::refusal(secondary, &writable), DiagnosticAnalysisIssue::SourceChanged);
        }
    }

    /// The report showed the trouble at 12:00:01. The server hides its start and names itself.
    #[test]
    fn an_answer_without_the_start_of_its_server_needs_what_the_question_is_about() {
        let read = server(Some("id"), None, true);
        let report = UtcInstant::parse(&read.observed_until).unwrap();
        let says = |since: Option<&str>| HiddenStart {
            answer: UnplacedAnswer::new("start", None).needs("the right"),
            ran_since: since.map(|since| UtcInstant::parse(since).unwrap()),
        };
        let [before, at, after] = ["2026-11-15T11:59:00Z", "2026-11-15T12:00:01Z", "2026-11-15T12:00:30Z"];
        for (needs, silent, unproven) in
            [(SameAs::Run, false, false), (SameAs::Request, false, true), (SameAs::Database, true, true)]
        {
            let question = Question(ReadAuthority::Local, needs);
            let scope = Scope::from_context(question, &read).unwrap().since(&report, None);
            assert!(scope.is_place_of(&read) && scope.accepts_question(question));
            for start in [None, Some(at), Some(after)] {
                assert_eq!(scope.accepts_answer(&read, Some(&says(start))), unproven, "{needs:?} {start:?}");
            }
            assert!(scope.accepts_answer(&read, Some(&says(Some(before)))), "{needs:?}");
            assert_eq!(scope.accepts_answer(&read, None), silent, "{needs:?}");
            // Whoever dropped the answer tells the person which right would have shown it, and it's no missing right.
            let dropped = scope.check_answer(&read, Some(&says(None))).err();
            let why = dropped.map(|error| (error.code, error.diagnostic().unwrap().refusal.as_ref().unwrap().labels()));
            let right = || (ErrorCode::Unsupported, ("unproven-run", "the right".to_owned()));
            assert_eq!(why, (!unproven).then(right), "{needs:?}");
            // The start that this server hides can't be the one of a server that says it.
            let named = server(Some("id"), Some("started"), true);
            assert!(!scope.is_place_of(&named) && scope.check_answer(&named, None).is_err());
            for other in [SameAs::Run, SameAs::Request, SameAs::Database] {
                assert_eq!(scope.accepts_question(Question(ReadAuthority::Local, other)), other == needs);
            }
        }
    }

    /// An answer that didn't count for one look at the trouble says nothing about the next one.
    #[test]
    fn a_question_without_the_start_of_its_server_is_about_one_look_at_the_trouble() {
        let at = |second: u32| UtcInstant::parse(&format!("2026-11-15T12:00:{second:02}Z")).unwrap();
        let asked = |epoch| {
            let context = server(Some("id"), epoch, true);
            let scope = Scope::from_context(Question(ReadAuthority::Local, SameAs::Run), &context).unwrap();
            let scope = scope.since(&at(5), None);
            [4, 5, 6].map(|second| scope.asks_about_no_later_look(&at(second)))
        };
        assert_eq!(asked(None), [false, true, true]);
        assert_eq!(asked(Some("started")), [false; 3], "the name of its run says enough");
    }

    /// Each question brings along how many answers to it didn't count, and a question that was refused for another reason
    /// has none.
    #[test]
    fn a_question_is_asked_three_times_if_no_answer_shows_the_run() {
        use DiagnosticAnalysisIssue::Refused;
        let read = server(Some("id"), None, true);
        let report = UtcInstant::parse(&read.observed_until).unwrap();
        let start = HiddenStart { answer: UnplacedAnswer::new("start", None).needs("the right"), ran_since: None };
        let refused = |before: Option<&DiagnosticAnalysisIssue>| {
            let scope = Scope::from_context(Question(ReadAuthority::Local, SameAs::Run), &read).unwrap();
            let error = scope.since(&report, before).check_answer(&read, Some(&start)).unwrap_err();
            Refused { refusal: error.diagnostic().unwrap().refusal.clone().unwrap() }
        };
        let mut before = Some(Refused { refusal: SourceRefusal::NOT_OFFERED });
        for (answers, again) in [(1, true), (2, true), (3, false)] {
            let why = refused(before.as_ref());
            assert_eq!((why.unproven_answers(), why.may_be_asked_again()), (answers, again));
            assert!(why.outlasts_polls(), "a poll knows nothing new about it");
            before = Some(why);
        }
    }

    /// A copy has the same rows of Query Store as its primary, but the question was planned for one of them. If they change
    /// places, the incident goes on at the other one, with a question of its own.
    #[test]
    fn the_answer_of_a_copy_is_never_taken_for_its_primarys() {
        let copy = |writable| {
            let mut other = server(Some("id"), None, writable);
            let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut other.partition else { panic!() };
            member.native = NativeIdentity::new("copy");
            other
        };
        let start = HiddenStart { answer: UnplacedAnswer::new("start", None).needs("the right"), ran_since: None };
        let question = Question(ReadAuthority::Local, SameAs::Database);
        // Both in both roles.
        let all = [true, false].map(|writable| [server(Some("id"), None, writable), copy(writable)]).concat();
        for asked in &all {
            let scope = Scope::from_context(question, asked).unwrap();
            for answered in &all {
                let changed = scope.check_answer(answered, Some(&start)).err();
                let expected = (asked != answered).then_some(CollectionStop::SourceChanged);
                assert_eq!(changed.as_ref().map(CollectionStop::from_error), expected, "{asked:?} {answered:?}");
            }
        }
    }

    /// The history of a database can say only which database it is from. One server alone takes its writes, so nobody has to
    /// say which one that is, or since when it runs.
    #[test]
    fn a_question_about_what_a_database_keeps_needs_only_the_database_that_takes_its_writes() {
        let question = |needs| Question(ReadAuthority::Local, needs);
        let read = |incarnation, writable| NativeReadContext {
            partition: SourcePartition::Target,
            ..server(incarnation, None, writable)
        };
        let primary = read(Some("id"), true);
        let scope = Scope::from_context(question(SameAs::Database), &primary).unwrap();
        assert!(scope.accepts_question(question(SameAs::Database)) && scope.accepts_answer(&primary, None));
        let kept = scope.local().unwrap();
        assert!(kept.is_valid() && kept.names_only_its_database());
        let copy = LocalResourceReadScope { database_writable: Some(false), ..kept.clone() };
        let mut unknown = kept.clone();
        unknown.target.incarnation = None;
        assert!(!copy.is_valid() && !unknown.is_valid(), "a saved one can say no less");
        let on_a_server = Scope::from_context(question(SameAs::Database), &server(Some("id"), None, true)).unwrap();
        assert!(!on_a_server.local().unwrap().names_only_its_database());
        let others = [read(Some("other"), true), read(Some("id"), false), server(Some("id"), None, true)];
        for other in
            others.into_iter().chain([server(Some("id"), None, false), server(Some("id"), Some("started"), true)])
        {
            assert!(!scope.accepts_answer(&other, None), "{other:?}");
        }
        let unknown = [read(None, true), read(Some("id"), false)].map(|read| (SameAs::Database, read));
        for (needs, read) in
            unknown.into_iter().chain([SameAs::Run, SameAs::Request].map(|needs| (needs, primary.clone())))
        {
            assert!(Scope::from_context(question(needs), &read).is_err(), "{needs:?} {read:?}");
        }
    }

    /// The regular read of what a database keeps says no more than which database it is. Its question goes over a connection
    /// whose polls also name the server, so the two never say the same.
    #[test]
    fn whoever_takes_the_writes_can_be_asked_about_a_report_of_what_the_database_keeps() {
        let report = |incarnation, writable| NativeReadContext {
            partition: SourcePartition::Target,
            ..server(incarnation, None, writable)
        };
        let asked_at = |needs, writable| {
            let route = server(Some("id"), None, writable);
            Scope::from_context(Question(ReadAuthority::Local, needs), &route).unwrap()
        };
        let writer = asked_at(SameAs::Database, true);
        assert!(writer.matches_original_context(&report(Some("id"), true)));
        assert!(!writer.accepts_answer(&report(Some("id"), true), None), "an answer names the server that was asked");
        for other in [report(Some("other"), true), report(Some("id"), false), report(None, true)] {
            assert!(!writer.matches_original_context(&other), "{other:?}");
        }
        for (needs, writable) in [(SameAs::Database, false), (SameAs::Run, true), (SameAs::Request, true)] {
            let scope = asked_at(needs, writable);
            assert!(!scope.matches_original_context(&report(Some("id"), true)), "{needs:?} {writable}");
        }
    }

    /// The incident goes on after the collector had to connect again, so the next report is younger than its login.
    #[test]
    fn a_new_report_makes_an_answer_count_that_the_one_before_it_did_not() {
        let read = server(Some("id"), None, true);
        let at = |time: &str| UtcInstant::parse(&format!("2026-11-15T12:{time}Z")).unwrap();
        let answer = UnplacedAnswer::new("start", None).needs("the right");
        let connected_again = HiddenStart { answer, ran_since: Some(at("05:00")) };
        let scope = Scope::from_context(Question(ReadAuthority::Local, SameAs::Run), &read).unwrap();
        for (report, counts) in [("04:00", false), ("06:00", true)] {
            assert_eq!(scope.clone().since(&at(report), None).accepts_answer(&read, Some(&connected_again)), counts);
        }
    }

    /// A member that nobody knows can be another server each time.
    #[test]
    fn a_question_never_goes_to_a_server_without_a_name() {
        let mut read = server(Some("id"), None, true);
        read.partition = SourcePartition::InstanceLocal { member: None, epoch: Some("started".into()) };
        for needs in [SameAs::Run, SameAs::Request, SameAs::Database] {
            let question = Question(ReadAuthority::Local, needs);
            assert!(Scope::from_context(question, &read).is_err());
            let part = MissingIdentity::Member;
            assert_eq!(Scope::refusal(question, &read), DiagnosticAnalysisIssue::MissingNativeIdentity { part });
        }
        let unknown_role = NativeReadContext { database_writable: None, ..server(Some("id"), None, true) };
        let question = Question(ReadAuthority::Local, SameAs::Run);
        assert!(Scope::from_context(question, &unknown_role).is_err());
        let part = MissingIdentity::Role;
        assert_eq!(Scope::refusal(question, &unknown_role), DiagnosticAnalysisIssue::MissingNativeIdentity { part });
    }

    /// The incident is about the server, and so is the question. Only the engine knows which of its questions fit that.
    #[test]
    fn a_question_about_a_whole_server_goes_out_only_if_the_engine_declares_that_kind() {
        let database = server(Some("id"), Some("started"), true);
        let SourcePartition::InstanceLocal { member: Some(whole), .. } = &database.partition else { panic!() };
        let target = CollectionTarget::Shared(whole.clone());
        let context = NativeReadContext { target, database_writable: None, ..database.clone() };
        let of = |kinds| Question(ReadAuthority::LocalOrShared(kinds), SameAs::Run);
        let asked = of(&[SharedResourceKind::Instance]);
        let scope = Scope::from_context(asked, &context).unwrap();
        assert!(scope.accepts_question(asked) && scope.accepts_answer(&context, None));
        assert_eq!(scope.target(), context.target);
        for other in [of(&[SharedResourceKind::Pool]), of(&[]), Question(ReadAuthority::Local, SameAs::Run)] {
            assert!(!Scope::supports_target(other, &context.target) && !scope.accepts_question(other));
            assert!(Scope::from_context(other, &context).is_err());
            assert_eq!(Scope::refusal(other, &context), DiagnosticAnalysisIssue::Unsupported);
        }
        assert!(matches!(Scope::from_context(asked, &database), Ok(Scope::Local(_))), "or about one database of it");
    }
}
