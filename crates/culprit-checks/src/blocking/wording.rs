//! The words for a lock, for the session that holds it and for what to do about it.
use culprit_model::{
    format,
    i18n::{Message, MessageValue},
    message,
    profile::ClassifiedLockKind,
    t,
};
use culprit_protocol::{
    ActivityWaitOwner, Session, SessionStatementContext,
    activity::{CodeContent, CodePhase, LockWait, NameLookup, RequestCode, TransactionWaitOwner},
    blocking::{BlockingClassifier, HeadKind},
};

fn render_lock_kind(kind: ClassifiedLockKind) -> String {
    match kind {
        ClassifiedLockKind::Exclusive(scope) => t!("core.blocking.lock.exclusive", scope = scope.as_str()),
        ClassifiedLockKind::Shared(scope) => t!("core.blocking.lock.shared", scope = scope.as_str()),
        ClassifiedLockKind::IntentExclusive(scope) => t!("core.blocking.lock.intent_exclusive", scope = scope.as_str()),
        ClassifiedLockKind::IntentShared(scope) => t!("core.blocking.lock.intent_shared", scope = scope.as_str()),
        ClassifiedLockKind::Update(scope) => t!("core.blocking.lock.update", scope = scope.as_str()),
        ClassifiedLockKind::IntentUpdate => t!("core.blocking.lock.intent_update"),
        ClassifiedLockKind::SharedAndIntent => t!("core.blocking.lock.shared_and_intent"),
        ClassifiedLockKind::SchemaStability => t!("core.blocking.lock.schema_stability"),
        ClassifiedLockKind::SchemaChange => t!("core.blocking.lock.schema_change"),
        ClassifiedLockKind::BulkLoad => t!("core.blocking.lock.bulk_load"),
        ClassifiedLockKind::KeyRange => t!("core.blocking.lock.key_range"),
        ClassifiedLockKind::Row => t!("core.blocking.lock.row"),
        ClassifiedLockKind::TableWideExclusive => t!("core.blocking.lock.table_wide_exclusive"),
        ClassifiedLockKind::Any => t!("core.blocking.lock.any"),
        ClassifiedLockKind::Named(mode) => t!("core.blocking.lock.named", mode = mode),
        ClassifiedLockKind::NamedMode(mode) => t!("core.blocking.lock.named_mode", mode = mode),
    }
}

fn lock_kind<Native, C: BlockingClassifier + ?Sized>(
    classifier: &C,
    wait_type: Option<&str>,
    lock: Option<&LockWait<Native>>,
) -> Option<String> {
    let mode = lock.and_then(|l| l.mode.as_deref());
    let resource = lock.and_then(|l| l.resource.as_deref());
    classifier.classify_lock(wait_type, mode, resource).map(render_lock_kind)
}

/// The lock's kind and the locked object, as far as each is known.
pub(super) fn lock_phrase<Native, C: BlockingClassifier + ?Sized>(
    classifier: &C,
    wait_type: Option<&str>,
    lock: Option<&LockWait<Native>>,
) -> Option<String> {
    let object = lock.and_then(|l| l.object.as_deref());
    match (lock_kind(classifier, wait_type, lock), object) {
        (Some(kind), Some(object)) => Some(t!("core.blocking.lock.on", lock = kind, object = object)),
        (Some(kind), None) => Some(kind),
        (None, Some(object)) => Some(t!("core.blocking.lock.any_on", object = object)),
        (None, None) => wait_type.map(str::to_string),
    }
}

/// What the SQL beside a session is. An idle session's last SQL is context: its locks can be older.
pub fn statement_label(context: SessionStatementContext) -> Message {
    match context {
        SessionStatementContext::CurrentRequest => message!("view.session_census.sql.current"),
        SessionStatementContext::PriorSessionBatch => message!("view.session_census.sql.previous"),
        SessionStatementContext::PreviousStatement => message!("view.session_census.sql.previous_statement"),
    }
}

/// What a server calls the one prepared transaction that is meant. `None` if it only says that there is one.
pub(crate) fn named_prepared(owner: &ActivityWaitOwner) -> Option<&str> {
    match owner {
        ActivityWaitOwner::Transaction { native_id, owner: TransactionWaitOwner::Prepared } => {
            owner.has_causal_identity().then_some(native_id)
        }
        _ => None,
    }
}

/// What a transaction without a session is called.
pub(crate) fn transaction_name(owner: TransactionWaitOwner, native_id: &str) -> Message {
    match owner {
        TransactionWaitOwner::Active => {
            message!("core.blocking.transaction.active", id = MessageValue::name(native_id))
        }
        TransactionWaitOwner::Prepared => message!("core.blocking.transaction.prepared"),
        TransactionWaitOwner::Orphaned => message!("core.blocking.transaction.orphaned"),
        TransactionWaitOwner::Recovery => message!("core.blocking.transaction.recovery"),
    }
}

/// Which code a request ran, and if it has no current statement, why. The text of a batch isn't part of the words.
pub fn code_note(code: &RequestCode) -> Message {
    let why = match code.phase {
        CodePhase::Running => None,
        CodePhase::Compiling => Some(message!("view.request_code.compiling")),
        CodePhase::Ended => Some(message!("view.request_code.ended")),
        CodePhase::Unknown => Some(message!("view.request_code.unknown")),
    };
    let mut words = Vec::from_iter(why);
    match &code.content {
        CodeContent::Batch { text } if text.is_available() => words.push(message!("view.request_code.batch")),
        CodeContent::Batch { .. } | CodeContent::Unknown => {}
        CodeContent::Module { name: Some(name), .. } => {
            words.push(message!("view.request_code.module", module = MessageValue::name(name)));
        }
        CodeContent::Module { object, name: None, lookup } => {
            words.push(message!("view.request_code.unnamed_module", object = MessageValue::name(&object.id)));
            words.extend(lookup.as_ref().map(how_to_find_the_name));
        }
    }
    Message::paragraph(words)
}

/// Follows a sentence that says whose name is missing.
pub(super) fn how_to_find_the_name(lookup: &NameLookup) -> Message {
    message!(
        "view.request_code.lookup",
        command = MessageValue::name(&lookup.command),
        permission = MessageValue::name(&lookup.permission)
    )
}

/// The SQL verb a session is executing ("SELECT", "UPDATE"), read from the command label or leading SQL keyword.
fn statement_verb(session: &Session) -> Option<&'static str> {
    const VERBS: [&str; 12] = [
        "SELECT", "INSERT", "UPDATE", "DELETE", "MERGE", "REPLACE", "CREATE", "ALTER", "DROP", "TRUNCATE", "CALL",
        "WITH",
    ];
    let verb = |word: &str| {
        let upper = word.trim_start_matches('(').to_ascii_uppercase();
        let verb = VERBS.into_iter().find(|verb| *verb == upper)?;
        Some(if verb == "WITH" { "SELECT" } else { verb })
    };
    session
        .command
        .as_deref()
        .and_then(|c| c.split_whitespace().next())
        .and_then(verb)
        .or_else(|| session.sql.as_deref().and_then(|t| t.split_whitespace().next()).and_then(verb))
}

pub(super) fn session_headline(kind: HeadKind, head: &str, session: Option<&Session>, behind: &str) -> String {
    let head_ms = session.and_then(|s| s.elapsed_ms);
    match kind {
        HeadKind::IdleInTransaction => match head_ms {
            Some(ms) => t!(
                "core.blocking.headline.idle_in_transaction_for",
                head = head,
                duration = format::duration(ms),
                behind = behind
            ),
            None => t!("core.blocking.headline.idle_in_transaction", head = head, behind = behind),
        },
        HeadKind::Running => {
            let statement = match session.and_then(|s| s.maintenance) {
                Some(kind) => kind.label(),
                None => match session.and_then(statement_verb) {
                    Some(verb) => message!("core.blocking.statement_verb", verb = MessageValue::word(verb)).render(),
                    None => t!("core.blocking.statement"),
                },
            };
            match head_ms {
                Some(ms) => t!(
                    "core.blocking.headline.running_for",
                    head = head,
                    statement = statement,
                    duration = format::duration(ms),
                    behind = behind
                ),
                None => t!("core.blocking.headline.running", head = head, statement = statement, behind = behind),
            }
        }
        HeadKind::Waiting => t!("core.blocking.headline.waiting", head = head, behind = behind),
        HeadKind::Idle => t!("core.blocking.headline.idle", head = head, behind = behind),
        HeadKind::Unknown => t!("core.blocking.headline.unknown", head = head, behind = behind),
    }
}

pub(super) fn advice<C: BlockingClassifier + ?Sized>(
    classifier: &C,
    kind: HeadKind,
    head: &str,
    wait_type: Option<&str>,
) -> String {
    let readers = wait_type.is_some_and(|w| classifier.is_reader_lock_wait(w));
    match kind {
        HeadKind::IdleInTransaction => {
            let prevent = classifier.idle_in_transaction_prevention_advice();
            [t!("core.blocking.advice.idle_in_transaction", head = head), prevent].join(" ")
        }
        HeadKind::Running => {
            let mut sentences = vec![t!("core.blocking.advice.running")];
            if readers && let Some(extra) = classifier.reader_lock_advice() {
                sentences.push(extra);
            }
            sentences.join(" ")
        }
        HeadKind::Waiting => t!("core.blocking.advice.waiting", head = head),
        HeadKind::Idle => t!("core.blocking.advice.idle", head = head),
        HeadKind::Unknown => t!("core.blocking.advice.unknown"),
    }
}

#[cfg(test)]
mod tests {
    use super::{advice, code_note, lock_kind, lock_phrase, render_lock_kind, session_headline};
    use crate::blocking::made_up_engine::ENGINE;
    use culprit_model::{
        NativeIdentity,
        plan::{DefinitionPayload, PayloadUnavailable},
        profile::{ClassifiedLockKind as Kind, LockScope as Scope},
    };
    use culprit_protocol::{
        activity::{CodeContent, CodeIdentity, CodePhase, LockWait, NameLookup, RequestCode},
        blocking::HeadKind,
    };

    #[test]
    fn every_lock_an_engine_can_name_reads_as_words() {
        const SCOPES: [Scope; 5] = [Scope::None, Scope::InsertIntention, Scope::Gap, Scope::Row, Scope::Table];
        type Scoped = fn(Scope) -> Kind;
        let scoped: [(Scoped, &str); 5] = [
            (Kind::Exclusive, "an exclusive"),
            (Kind::Shared, "a shared"),
            (Kind::IntentExclusive, "an intent-exclusive"),
            (Kind::IntentShared, "an intent-shared"),
            (Kind::Update, "an update"),
        ];
        for (kind, words) in scoped {
            for (scope, place) in SCOPES.into_iter().zip(["", " insert-intention", " gap", " row", " table"]) {
                assert_eq!(render_lock_kind(kind(scope)), format!("{words}{place} lock"));
            }
        }
        for (kind, words) in [
            (Kind::IntentUpdate, "an intent-update lock"),
            (Kind::SharedAndIntent, "a shared-and-intent lock"),
            (Kind::SchemaStability, "a schema-stability lock"),
            (Kind::SchemaChange, "a schema-change lock"),
            (Kind::BulkLoad, "a bulk-load lock"),
            (Kind::KeyRange, "a key-range lock"),
            (Kind::Row, "a row lock"),
            (Kind::TableWideExclusive, "a table-wide exclusive lock"),
            (Kind::Any, "a lock"),
            (Kind::Named("RowExclusiveLock".into()), "a RowExclusiveLock"),
            (Kind::NamedMode("SIREAD".into()), "a SIREAD lock"),
        ] {
            assert_eq!(render_lock_kind(kind), words);
        }
    }

    #[test]
    fn a_lock_phrase_says_as_much_as_was_read() {
        let lock: LockWait<()> = LockWait {
            session: "2".into(),
            mode: Some("CUSTOM_WRITE".into()),
            resource: Some("TABLE".into()),
            object: Some("shop.orders".into()),
            index: None,
            native: None,
        };
        let phrase = |wait, lock| lock_phrase::<(), _>(&ENGINE, wait, lock);
        assert_eq!(lock_kind(&ENGINE, None, Some(&lock)).as_deref(), Some("an exclusive table lock"));
        assert_eq!(phrase(Some("CUSTOM_READ_LOCK"), Some(&lock)).as_deref(), Some("a shared row lock on shop.orders"));
        assert_eq!(phrase(Some("CUSTOM_READ_LOCK"), None).as_deref(), Some("a shared row lock"));
        assert_eq!(phrase(Some("OTHER_WAIT"), None).as_deref(), Some("OTHER_WAIT"));
        let object_only = LockWait { mode: None, resource: None, ..lock.clone() };
        assert_eq!(phrase(None, Some(&object_only)).as_deref(), Some("a lock on shop.orders"));
        assert_eq!(phrase(None, None), None);
    }

    #[test]
    fn a_headline_without_session_details_still_says_what_the_head_is_doing() {
        for (kind, headline) in [
            (HeadKind::IdleInTransaction, "Session 1 is idle in an open transaction; 2 wait."),
            (HeadKind::Running, "Session 1 is running a statement while holding locks; 2 wait."),
            (HeadKind::Waiting, "Session 1 waits for a lock itself and may only be ahead in the queue; 2 wait."),
            (HeadKind::Idle, "Session 1 holds locks without running anything; 2 wait."),
            (HeadKind::Unknown, "Session 1 is reported as a blocker; 2 wait."),
        ] {
            assert_eq!(session_headline(kind, "1", None, "2 wait"), headline);
        }
    }

    #[test]
    fn the_advice_fits_what_the_head_is_doing_and_who_waits() {
        for (kind, wait, start, engine_part) in [
            (HeadKind::IdleInTransaction, None, "The application opened a transaction", Some("custom_idle_tx_timeout")),
            (
                HeadKind::Running,
                Some("CUSTOM_READ_LOCK"),
                "A long statement is holding locks",
                Some("snapshot readers"),
            ),
            (HeadKind::Running, Some("CUSTOM_WRITE_LOCK"), "A long statement is holding locks", None),
            (HeadKind::Waiting, None, "Whom session 1 waits for wasn't read", None),
            (HeadKind::Idle, None, "Session 1 isn't running anything", None),
            (HeadKind::Unknown, None, "Culprit could not safely match this blocker", None),
        ] {
            let advice = advice(&ENGINE, kind, "1", wait);
            assert!(advice.starts_with(start), "{advice}");
            assert_eq!(engine_part.is_some_and(|part| advice.contains(part)), engine_part.is_some(), "{advice}");
            assert_eq!(advice.contains("custom engine"), wait == Some("CUSTOM_READ_LOCK"), "{advice}");
        }
    }

    #[test]
    fn a_request_names_its_code_and_says_why_it_has_no_statement() {
        let note = |phase, content| {
            let identity = CodeIdentity::new(NativeIdentity::new("02AB"));
            code_note(&RequestCode { identity, content, phase }).render()
        };
        let how = || NameLookup { command: "NAME OF 7".into(), permission: "SEE NAMES".into() };
        let module =
            |name: Option<&str>, lookup| CodeContent::module(NativeIdentity::new("7"), name.map(String::from), lookup);
        let batch = |text| CodeContent::Batch { text };
        let text = || batch(DefinitionPayload::from_redacted_text("SELECT 1".into()));
        let unread = || batch(DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized });
        let compiling = "The server was still compiling the code of this request, so it named no statement of it.";
        let ended = "The last statement of this request had ended, but the request itself hadn't.";
        let unknown = "The current statement isn't known.";
        let whole = "Any SQL shown for the request is its whole batch.";
        let unnamed = "The request was in a procedure or another module with the object ID 7. Its name wasn't read.";
        for (phase, content, expected) in [
            (CodePhase::Compiling, text(), format!("{compiling} {whole}")),
            (CodePhase::Compiling, unread(), compiling.into()),
            (CodePhase::Unknown, text(), format!("{unknown} {whole}")),
            (CodePhase::Unknown, CodeContent::Unknown, unknown.into()),
            (
                CodePhase::Ended,
                module(Some("dbo.close_day"), None),
                format!("{ended} The request was in dbo.close_day."),
            ),
            (CodePhase::Ended, module(None, None), format!("{ended} {unnamed}")),
            (CodePhase::Running, module(Some("dbo.close_day"), None), "The request was in dbo.close_day.".into()),
            (
                CodePhase::Ended,
                module(None, Some(how())),
                format!("{ended} {unnamed} NAME OF 7 shows it to a login with the right SEE NAMES."),
            ),
        ] {
            assert_eq!(note(phase, content), expected);
        }
    }
}
