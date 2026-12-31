//! What every incident that only one engine has must do. An engine's test hands over its list of kinds, so a new one is
//! tested by being in it.
use crate::{
    incident_limit::{CountedFailures, Extent, IncidentLimit},
    own_conditions::KnownCondition,
    own_incidents::KnownIncident,
    own_signals::OwnSignal,
    who::LOCK_HOLDER,
};
use culprit_model::{derived_diagnosis::DerivedParticipantRole, i18n::Message, redact::redact_message_values};
use culprit_protocol::{
    NativeRecordIdentity,
    derived_diagnosis::responsibility::{Named, PartEvidence, Responsibility, Suspect},
    diagnostic_revision::{IncidentRecovery, Moment, OldMoment},
    own_histories::OwnHistories,
    recipes::{Asks, OwnCase, Trigger},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{collections::BTreeMap, fmt::Debug, time::Duration};

/// Reads what reports and open cases have, one line for each. Every kind has a line, and each line is written again as it
/// was. `between_reads` says when a case was that only two reads show together, see [`between_two_reads`].
pub fn saved_incidents<Incident>(
    kinds: &[OwnCase],
    lines: &str,
    between_reads: impl Fn(&Incident) -> Option<Moment>,
) -> Vec<Incident>
where
    Incident: KnownIncident + Serialize + DeserializeOwned,
{
    let all = saved(kinds, lines, |one: &Incident| (one.is_valid(), one.trigger()));
    let (mut titles, mut culprits) = (Titles::default(), Culprits::default());
    for one in &all {
        let kind = one.trigger().name();
        says_what_it_must(kind, one.incident_limit(), &one.responsible());
        culprits.add(one.trigger(), &one.responsible(), &one.names(), &[]);
        titles.add(kind, &one.title());
        says_something(kind, &one.guidance());
        says_something(kind, &one.verification());
        let has_no_time = is_only_in_an_incident(one.recovery_policy());
        assert_eq!(between_reads(one).is_some(), has_no_time, "{kind} was between two reads, or says when it was");
        opens_only_from_a_row_that_it_keeps(kind, one);
    }
    culprits.are_all_named();
    all
}

/// A case that keeps the references of its rows names the one that shows it, and no other row can open it.
fn opens_only_from_a_row_that_it_keeps(kind: &str, one: &(impl KnownIncident + Serialize)) {
    let mut kept = Vec::new();
    native_keys(&serde_json::to_value(one).unwrap(), &mut kept);
    assert!(kept.is_empty() || kept.iter().any(|row| one.can_open_from(row)), "{kind} refuses each row that it keeps");
    for row in kept {
        let NativeRecordIdentity::Operational { source, .. } = row else { continue };
        let another = NativeRecordIdentity::Operational { source, key: "another row".into() };
        assert!(!one.can_open_from(&another), "{kind} opens from a row that it doesn't keep");
    }
}

fn native_keys(value: &Value, found: &mut Vec<NativeRecordIdentity>) {
    match value {
        Value::Object(fields) => {
            found.extend(fields.get("native_key").map(|key| serde_json::from_value(key.clone()).unwrap()));
            fields.values().for_each(|field| native_keys(field, found));
        }
        Value::Array(items) => items.iter().for_each(|item| native_keys(item, found)),
        _ => {}
    }
}

/// For the `between_reads` of an engine that compares reads.
pub fn between_two_reads<Own: OwnHistories>(incident: &Own::Incident) -> Option<Moment> {
    Own::happened(Own::change(incident)?).unwrap()
}

/// A kind that needs no time, because the two reads that show it have it. In a single read nobody would find it, and the
/// other cases of that read would be lost with it.
fn is_only_in_an_incident(over: IncidentRecovery) -> bool {
    over.old_moment() == Some(OldMoment::OnlyInAnIncident)
}

/// How far each of these cases goes by what it has kept.
pub fn extents<Incident: KnownIncident>(
    all: &[Incident],
) -> impl Iterator<Item = (&'static str, IncidentLimit, Extent)> {
    all.iter().map(|one| (one.trigger().name(), one.incident_limit(), one.incident_extent()))
}

/// The lines of [`saved_incidents`] for what a poll or a later read shows of a request.
pub fn saved_signals<Signal>(kinds: &[OwnCase], lines: &str) -> Vec<Signal>
where
    Signal: OwnSignal + Serialize + DeserializeOwned,
{
    let all = saved(kinds, lines, |one: &Signal| (one.is_valid(), one.declared().trigger));
    let mut culprits = Culprits::default();
    for one in &all {
        let declared = one.declared();
        let kind = declared.trigger.name();
        says_what_it_must(kind, declared.limit, &declared.responsible);
        culprits.add(declared.trigger, &declared.responsible, &[], &[]);
        assert!(!is_only_in_an_incident(declared.over), "one poll shows a {kind}");
    }
    culprits.are_all_named();
    all
}

/// A case that a server's own records show, and rows that show it: one that opens it, and one that is just below its
/// limit. An engine that finds its cases in more than one dataset says in which one these rows are.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(bound(deserialize = "Case: DeserializeOwned, Dataset: DeserializeOwned, Row: DeserializeOwned"))]
struct ShownCase<Case, Dataset, Row> {
    saved: Case,
    #[serde(default = "Option::default", skip_serializing_if = "Option::is_none")]
    dataset: Option<Dataset>,
    #[serde(default = "Vec::new", skip_serializing_if = "Vec::is_empty")]
    rows: Vec<Row>,
}

/// What a row shows: the case, how far it goes, the parts that the row names as responsible for it, and whom the other rows
/// of the same read name.
pub type Shown<Condition> = (Condition, Extent, Vec<Named>, Vec<Suspect>);

/// The lines of [`saved_incidents`] for what a server's own records show, each with rows. `shown_by` finds the case in a
/// row, as a capture of that dataset does. `others` are the kinds that no row shows by itself. Every kind opens from its
/// limit on.
pub fn saved_conditions<Condition, Dataset, Row>(
    kinds: &[OwnCase],
    lines: &str,
    shown_by: impl Fn(Option<Dataset>, &Row) -> Option<Shown<Condition>>,
    others: &[(&'static str, Extent)],
) where
    Condition: KnownCondition + Serialize + DeserializeOwned + PartialEq + Debug,
    Dataset: Copy + Serialize + DeserializeOwned,
    Row: Serialize + DeserializeOwned,
{
    let all = saved(kinds, lines, |one: &ShownCase<Condition, Dataset, Row>| {
        (one.saved.is_valid(), one.saved.declared().trigger)
    });
    let (mut titles, mut culprits, mut shown) = (Titles::default(), Culprits::default(), Vec::new());
    for ShownCase { saved, dataset, rows } in &all {
        let declared = saved.declared();
        let kind = declared.trigger.name();
        says_what_it_must(kind, declared.limit, &declared.responsible);
        assert!(!is_only_in_an_incident(declared.over), "one read shows a {kind}");
        titles.add(kind, &saved.title());
        for row in rows {
            let (case, extent, named, beside) =
                shown_by(*dataset, row).unwrap_or_else(|| panic!("a row of {kind} shows nothing"));
            assert_eq!(&case, saved, "what a row of {kind} shows");
            culprits.add(declared.trigger, &declared.responsible, &named, &beside);
            shown.push((kind, declared.limit, extent));
        }
        culprits.add(declared.trigger, &declared.responsible, &[], &[]);
        let others = others.iter().filter(|(other, _)| *other == kind);
        shown.extend(others.map(|(_, extent)| (kind, declared.limit, extent.clone())));
    }
    culprits.are_all_named();
    opens_from_its_limit_on(kinds, shown);
}

/// The case in each line of [`saved_conditions`], for the tests of a host.
pub fn saved_cases(lines: &str) -> impl Iterator<Item = serde_json::Value> {
    lines.lines().map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap()["saved"].take())
}

/// Two kinds with the same title can't be told apart in the history of incidents, and neither can two cases of a kind if a
/// saved title hides what tells them apart.
#[derive(Default)]
struct Titles<'a>(BTreeMap<String, &'a str>);

impl<'a> Titles<'a> {
    fn add(&mut self, kind: &'a str, title: &Message) {
        let said = says_something(kind, title);
        // What isn't said to be a name or a measurement can be a value of a statement, and these look like one.
        let looks_like_a_value = |text: &str| text.contains(|one: char| one.is_ascii_digit() || one == '\'');
        let hides = |text: &str| if looks_like_a_value(text) { "?".to_owned() } else { text.to_owned() };
        let mut saved = title.clone();
        redact_message_values(&mut saved, &hides);
        assert_eq!(saved.render(), said, "a saved {kind} hides a part of its title");
        let first = *self.0.entry(said).or_insert(kind);
        assert_eq!(first, kind, "two kinds are called {:?}", title.render());
    }
}

/// Whom and what each kind declares as responsible, and whom its examples name. A suspect that no example names is a
/// promise that no report keeps, and one that nobody declared would be dropped without a word.
#[derive(Default)]
struct Culprits<'a>(BTreeMap<(&'a str, String), Suspects>);

/// Each member of a ring waited for the next one.
const IN_A_RING: Suspect = Suspect::Session(DerivedParticipantRole::IntermediateBlocker);

#[derive(Default)]
struct Suspects {
    asks: Option<Asks>,
    declared: &'static [Suspect],
    named: Vec<Suspect>,
}

impl<'a> Culprits<'a> {
    fn add(&mut self, trigger: Trigger, responsible: &Responsibility, names: &[Named], beside: &[Suspect]) {
        let (kind, asks) = match trigger {
            Trigger::Own((kind, asks)) => (kind, Some(asks)),
            Trigger::Shared(shared) => (shared.name(), None),
        };
        // A kind can hold its cases responsible in several ways, and each has to keep its promise.
        let one = self.0.entry((kind, format!("{:?}", responsible.suspects()))).or_default();
        (one.asks, one.declared) = (asks, responsible.suspects());
        for suspect in names.iter().flat_map(Named::suspects).chain(beside.iter().copied()) {
            assert!(responsible.expects(suspect), "{kind} names somebody whom it doesn't declare: {suspect:?}");
            one.named.push(suspect);
        }
        for named in names {
            let Named::Session(named) = named else { continue };
            // A report would show the session and say beside it that nobody knows who was responsible.
            assert!(named.session.actor.is_identified(), "{kind} names {:?}, which isn't enough", named.session.actor);
        }
    }

    fn are_all_named(self) {
        for ((kind, _), Suspects { asks, declared, named }) in self.0 {
            let had_the_lock = |suspect: &Suspect| LOCK_HOLDER.expects(*suspect) || *suspect == IN_A_RING;
            let is_about_a_lock = LOCK_HOLDER.suspects().iter().all(|suspect| declared.contains(suspect));
            let can_only_be_in_the_row = |suspect: &&Suspect| match suspect {
                // Whoever works for a job or for maintenance is a session, and the polls find it.
                Suspect::Part(_, PartEvidence::RanAsParticipant) => false,
                // A further question can find what likely had a part.
                Suspect::Part(_, PartEvidence::Likely) => asks == Some(Asks::OwnReport),
                Suspect::Part(..) => true,
                // The polls show who had a lock, also for a record that says only who didn't get it.
                _ if is_about_a_lock && had_the_lock(suspect) => false,
                // A further question can name them.
                Suspect::Statement(_) | Suspect::Session(_) => asks == Some(Asks::OwnReport),
            };
            for suspect in declared.iter().filter(can_only_be_in_the_row) {
                assert!(named.contains(suspect), "{kind} declares {suspect:?}, and no example of it can name it");
            }
        }
    }
}

fn says_something(kind: &str, message: &Message) -> String {
    let said = message.render();
    assert!(!said.trim().is_empty(), "{kind} has an empty text");
    said
}

/// Every kind has a limit that something can stay below, or says why one is enough. And it names who can be responsible,
/// or says that nobody is, or what is missing to name somebody.
#[track_caller]
pub fn says_what_it_must(kind: &str, limit: IncidentLimit, responsible: &Responsibility) {
    match around(limit) {
        Ok([below, at]) => {
            assert!(!limit.is_reached_by(&below), "{kind} opens below its limit");
            assert!(limit.is_reached_by(&at), "{kind} doesn't open at its limit");
        }
        Err(why) => assert!(!why.is_empty(), "{kind} doesn't say why one is enough"),
    }
    match responsible {
        Responsibility::OneOf { who, unknown } => {
            assert!(!who.is_empty(), "{kind} names nobody");
            says_something(kind, &unknown());
        }
        Responsibility::Contributors { open: said } | Responsibility::Unnamed { missing: said } => {
            says_something(kind, &said());
        }
        Responsibility::ItsSubject => {}
        Responsibility::Nobody { reason } => {
            says_something(kind, &reason());
        }
    }
}

/// The last extent that this limit lets pass, and the first that it doesn't. A limit without a number says why.
fn around(limit: IncidentLimit) -> Result<[Extent; 2], &'static str> {
    Ok(match limit {
        IncidentLimit::Once(why) | IncidentLimit::Decided(why) => return Err(why),
        IncidentLimit::Repeats(least) => [least - 1, least].map(Extent::times),
        IncidentLimit::Often(often) => [often.times() - 1, often.times()].map(|times| Extent::times(times as u64)),
        IncidentLimit::Bytes(least) => [least - 1, least].map(|bytes| Extent::of_bytes(Some(bytes))),
        IncidentLimit::Lasts(least) => {
            [least - Duration::from_nanos(1), least].map(|lasts| Extent::lasting(Some(lasts)))
        }
        IncidentLimit::Wait(least) => {
            [least.lasts_ms - 1, least.lasts_ms].map(|ms| Extent::lasting(Some(Duration::from_millis(ms))))
        }
        IncidentLimit::Failures(least) => {
            [least.runs - 1, least.runs].map(|all| Extent::failed(all.into(), all.into()))
        }
    })
}

/// What rows or cases show of these kinds, on both sides of each limit. The rule of a kind has to measure what its limit
/// asks for, and something has to stay just below it.
#[track_caller]
pub fn opens_from_its_limit_on<'a>(
    kinds: &[OwnCase],
    shown: impl IntoIterator<Item = (&'a str, IncidentLimit, Extent)>,
) {
    let mut sides = BTreeMap::<&str, [bool; 2]>::new();
    for (kind, limit, extent) in shown {
        let is_enough = |extent: &Extent| limit.is_reached_by(extent) || limit.opens_if_shown_again(extent);
        // Each row of these is one event, and the host adds them up.
        let events = |number| (1..number).fold(extent.clone(), |all, _| all.and(extent.clone()));
        let extents = match limit {
            IncidentLimit::Repeats(least) if extent.count == Some(1) => vec![events(least - 1), events(least)],
            IncidentLimit::Often(often) if extent.count == Some(1) => {
                let times = often.times() as u64;
                vec![events(times - 1), events(times)]
            }
            _ => vec![extent],
        };
        let [below, enough] = sides.entry(kind).or_default();
        for extent in extents {
            let opens = is_enough(&extent);
            *enough |= opens;
            *below |= !opens && is_enough(&a_quarter_more(extent));
        }
        // These have no number to stay below. Their rule has decided already, and shows no case of what isn't one.
        *below |= matches!(limit, IncidentLimit::Once(_) | IncidentLimit::Decided(_));
    }
    for (kind, _) in kinds {
        let [below, enough] = sides.get(kind).copied().unwrap_or_default();
        assert!(enough, "no example shows how a {kind} opens");
        assert!(below, "no example shows what stays just below the limit of a {kind}");
    }
}

fn a_quarter_more(extent: Extent) -> Extent {
    let more = |number: u64| number + number.div_ceil(4);
    Extent {
        count: extent.count.map(more),
        failures: extent.failures.map(|all| CountedFailures { failed: more(all.failed), ..all }),
        lasts: extent.lasts.map(|lasts| lasts + lasts / 4),
        bytes: extent.bytes.map(more),
        ..extent
    }
}

fn saved<One>(kinds: &[OwnCase], lines: &str, says: fn(&One) -> (bool, Trigger)) -> Vec<One>
where
    One: Serialize + DeserializeOwned,
{
    let read = |line: &str| {
        let saved: One = serde_json::from_str(line).unwrap_or_else(|error| panic!("{error} in {line}"));
        assert_eq!(serde_json::to_string(&saved).unwrap(), line);
        assert!(says(&saved).0, "{line}");
        saved
    };
    let all: Vec<_> = lines.lines().map(read).collect();
    for (kind, _) in kinds {
        assert!(all.iter().any(|one| says(one).1.name() == *kind), "no line shows what a saved {kind} looks like");
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::message;

    const HOLDER: Suspect = Suspect::Session(DerivedParticipantRole::Retainer);

    /// What the guard says about a kind that declares `who`.
    fn is_kept(who: &'static [Suspect], asks: Asks, names: Vec<Suspect>) -> bool {
        let responsible = Responsibility::OneOf { who, unknown: || message!("view.case.who.cleanup") };
        let mut culprits = Culprits::default();
        culprits.add(Trigger::Own(("MadeUp", asks)), &responsible, &[], &names);
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| culprits.are_all_named())).is_ok()
    }

    #[test]
    fn a_session_that_nothing_names_is_a_broken_promise_unless_a_further_question_can_name_it() {
        assert!(!is_kept(&[HOLDER], Asks::OwnReport, vec![]));
        assert!(is_kept(&[HOLDER], Asks::OwnReport, vec![HOLDER]));
        assert!(is_kept(&[HOLDER], Asks::Reads(&["made-up.sessions"]), vec![]));
        // The polls find whoever had a lock, and nobody else.
        assert!(is_kept(LOCK_HOLDER.suspects(), Asks::OwnReport, vec![]));
        const OR_HAD_THE_LOCK: &[Suspect] = &crate::who::or_had_the_lock::<1, 7>([HOLDER]);
        assert!(!is_kept(OR_HAD_THE_LOCK, Asks::OwnReport, vec![]));
    }
}
