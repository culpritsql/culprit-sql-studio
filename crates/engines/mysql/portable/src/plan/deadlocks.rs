//! Parse already supplied InnoDB status; native reads, privileges and server timezone conversion remain caller-owned.
use culprit_model::plan::deadlock::{
    Deadlock, DeadlockIdentity, DeadlockParticipant, DeadlockPolicy, DeadlockProcess, DeadlockResource, LockHolder,
    classify_for,
};
use culprit_model::plan::{ClockWitness, DeadlockCodec};
use culprit_model::{ClientName, Result, t};

fn deadlock_policy() -> DeadlockPolicy {
    let values = crate::PLAN_POLICY.plan;
    let syntax = &crate::advice_fragments::ADVICE_SYNTAX;
    DeadlockPolicy {
        owner: Some(crate::ID),
        key_lookup_avoided_by_row_versions: values.deadlock_key_lookup_avoided_by_row_versions,
        write_lock_hint_sql: syntax.deadlock_write_lock_hint,
        rcsi_sql: syntax.deadlock_rcsi,
        retry_detail: values.deadlock_retry_detail.map(|detail| detail.to_message()),
    }
}

pub(super) struct InnodbStatus;

impl DeadlockCodec for InnodbStatus {
    fn parse(&self, text: &str, clock: Option<ClockWitness>) -> Result<Vec<Deadlock>> {
        let at = clock.and_then(|clock| {
            let local = local_time(text)?.replace(' ', "T");
            let utc = culprit_model::parse_utc_instant(&format!("{local}{clock}")).ok()?.to_rfc3339();
            Some(format!("{}Z", utc.strip_suffix("+00:00")?))
        });
        if latest_section(text).is_some() {
            Ok(parse_at(text, at))
        } else {
            Ok(parse_at(&format!("LATEST DETECTED DEADLOCK\n{text}"), at))
        }
    }
}

/// The time on the LATEST DETECTED DEADLOCK section, as InnoDB printed it (`2026-10-11 13:48:08`, the server's local
/// time).
pub fn local_time(text: &str) -> Option<String> {
    let start = text.find("LATEST DETECTED DEADLOCK")?;
    let line = text[start..].lines().skip(1).map(str::trim).find(|l| !l.is_empty() && !l.starts_with('-'))?;
    let mut p = line.split_whitespace();
    let (date, time) = (p.next()?, p.next()?);
    let looks_like_date = date.len() == 10 && date.chars().filter(|c| *c == '-').count() == 2;
    let looks_like_time = time.len() == 8 && time.chars().filter(|c| *c == ':').count() == 2;
    (looks_like_date && looks_like_time).then(|| format!("{date} {time}"))
}

#[derive(Default)]
struct Txn {
    id: String,
    /// InnoDB's transaction id, which lock lines name (`trx id 76`).
    trx: Option<String>,
    thread: Option<String>,
    host: Option<String>,
    user: Option<String>,
    statement: Vec<String>,
}

pub fn latest_section(text: &str) -> Option<&str> {
    let start = text.find("LATEST DETECTED DEADLOCK")?;
    let section = &text[start..];
    Some(&section[..section.find("\nTRANSACTIONS\n").unwrap_or(section.len())])
}

/// Attribute a graph using native lock-resource identifiers, never SQL text or dotted display labels.
pub fn native_databases(section: &str) -> culprit_model::Result<std::collections::BTreeSet<String>> {
    let mut databases = std::collections::BTreeSet::new();
    for line in section
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("RECORD LOCKS ") || line.starts_with("TABLE LOCK "))
    {
        let raw = line.split_once("table ").map(|(_, name)| name).ok_or_else(invalid)?;
        if !raw.starts_with('`') {
            return Err(invalid());
        }
        let end = culprit_model::dialect::quoted_end(raw.as_bytes(), 0, b'`', false).map_err(|_| invalid())?;
        if raw.as_bytes().get(end..end + 2) != Some(b".`") {
            return Err(invalid());
        }
        let end = culprit_model::dialect::quoted_end(raw.as_bytes(), end + 1, b'`', false).map_err(|_| invalid())?;
        let name = culprit_model::dialect::identifier_parts(&raw[..end]).ok_or_else(invalid)?;
        if name.len() != 2 {
            return Err(invalid());
        }
        databases.insert(name[0].clone());
    }
    if databases.is_empty() {
        return Err(invalid());
    }
    Ok(databases)
}

/// The LATEST DETECTED DEADLOCK section of `SHOW ENGINE INNODB STATUS` (or the whole output). `at` is its time in UTC, if
/// that is known. The printed one is in the server's own zone.
///
/// MySQL lists, per transaction, the locks it HOLDS and the one it is WAITING FOR. MariaDB lists the lock each one is
/// WAITING FOR and the locks it is CONFLICTING WITH, which belong to the other transaction: every lock line names its
/// owner (`trx id 76`), so holders are attributed by that, whichever format it is.
pub fn parse_at(text: &str, at: Option<String>) -> Vec<Deadlock> {
    let Some(section) = latest_section(text) else { return Vec::new() };
    let lines: Vec<&str> = section.lines().skip(1).collect();

    let mut txns: Vec<Txn> = Vec::new();
    let mut resources: Vec<DeadlockResource> = Vec::new();
    let mut rows: Vec<String> = Vec::new();
    let mut victim: Option<String> = None;
    let mut current: Option<String> = None;
    // Some(true): lock lines that follow are held; Some(false): waited for; None: transaction header.
    let mut holding: Option<bool> = None;
    let mut in_statement = false;
    let mut pending_record: Option<Pending> = None;

    let flush = |pending: &mut Option<Pending>,
                 heap: Option<&str>,
                 current: &Option<String>,
                 holding: Option<bool>,
                 txns: &[Txn],
                 resources: &mut Vec<DeadlockResource>,
                 rows: &mut Vec<String>| {
        let Some(Pending { object, index, page, mode, owner }) = pending.take() else { return };
        // The owner may be a transaction listed further down (MariaDB's CONFLICTING WITH): name it by its InnoDB id
        // until every transaction is known.
        let by_owner = owner.as_ref().map(|trx| {
            txns.iter()
                .find(|t| t.trx.as_deref() == Some(trx.as_str()))
                .map(|t| t.id.clone())
                .unwrap_or(format!("trx:{trx}"))
        });
        let Some(process) = by_owner.or_else(|| current.clone()) else { return };
        let row = format!("{page}/{}", heap.unwrap_or("?"));
        let id = format!("{object}/{index}/{row}");
        if !page.is_empty() {
            rows.push(row);
        }
        let idx = match resources.iter().position(|r| r.id == id) {
            Some(i) => i,
            None => {
                resources.push(DeadlockResource {
                    id: id.clone(),
                    kind: if index == "TABLE" { "TABLE".into() } else { "RECORD".into() },
                    object: Some(object),
                    index: (index != "TABLE").then_some(index),
                    holders: vec![],
                    waiters: vec![],
                });
                resources.len() - 1
            }
        };
        let r = &mut resources[idx];
        let entry = LockHolder { process, mode: Some(mode) };
        if holding == Some(false) { r.waiters.push(entry) } else { r.holders.push(entry) }
    };

    for raw in lines {
        let line = raw.trim_end();
        let t = line.trim();
        if t.starts_with("*** WAITING FOR THIS LOCK") || t.starts_with("*** CONFLICTING WITH") {
            flush(&mut pending_record, None, &current, holding, &txns, &mut resources, &mut rows);
            holding = Some(t.starts_with("*** CONFLICTING"));
            continue;
        }
        if let Some(rest) = t.strip_prefix("*** (").and_then(|r| r.split_once(')')) {
            flush(&mut pending_record, None, &current, holding, &txns, &mut resources, &mut rows);
            let (n, tail) = rest;
            let id = format!("({n})");
            if tail.contains("TRANSACTION:") {
                txns.push(Txn { id: id.clone(), ..Default::default() });
                holding = None;
                in_statement = false;
            } else if tail.contains("HOLDS THE LOCK") {
                holding = Some(true);
            } else if tail.contains("WAITING FOR THIS LOCK") {
                holding = Some(false);
            }
            current = Some(id);
            continue;
        }
        if let Some(rest) = t.strip_prefix("*** WE ROLL BACK TRANSACTION (") {
            flush(&mut pending_record, None, &current, holding, &txns, &mut resources, &mut rows);
            victim = rest.split(')').next().map(|n| format!("({n})"));
            continue;
        }
        if holding.is_none() {
            let Some(txn) = txns.last_mut() else { continue };
            if let Some(rest) = t.strip_prefix("TRANSACTION ")
                && txn.trx.is_none()
            {
                txn.trx = rest.split(',').next().map(|s| s.trim().to_string());
                continue;
            }
            if let Some(rest) = t.strip_prefix("MySQL thread id ").or_else(|| t.strip_prefix("MariaDB thread id ")) {
                txn.thread = rest.split(',').next().map(|s| s.trim().to_string());
                // "…, query id 40650 localhost root updating"
                if let Some(after) = rest.split("query id ").nth(1) {
                    let mut parts = after.split_whitespace().skip(1);
                    txn.host = parts.next().map(str::to_string);
                    txn.user = parts.next().map(str::to_string);
                }
                in_statement = true;
                continue;
            }
            if in_statement {
                if t.is_empty() {
                    in_statement = false;
                } else {
                    txn.statement.push(t.to_string());
                }
            }
            continue;
        }
        if t.starts_with("RECORD LOCKS ") || t.starts_with("TABLE LOCK ") {
            flush(&mut pending_record, None, &current, holding, &txns, &mut resources, &mut rows);
            let owner = t.split("trx id ").nth(1).and_then(|r| r.split_whitespace().next()).map(str::to_string);
            let object = t
                .split("table `")
                .nth(1)
                .map(|r| r.replace("`.`", ".").split('`').next().unwrap_or("").to_string())
                .unwrap_or_default();
            let mode = t
                .split("lock_mode ")
                .nth(1)
                .or_else(|| t.split("lock mode ").nth(1))
                .map(|m| mode_label(m.trim_end_matches(" waiting").trim()))
                .unwrap_or_default();
            if t.starts_with("TABLE LOCK ") {
                pending_record = Some(Pending { object, index: "TABLE".into(), page: String::new(), mode, owner });
                flush(&mut pending_record, None, &current, holding, &txns, &mut resources, &mut rows);
            } else {
                let index =
                    t.split(" index ").nth(1).and_then(|r| r.split_whitespace().next()).unwrap_or("").to_string();
                let page = t
                    .split("space id ")
                    .nth(1)
                    .map(|r| r.split(" n bits").next().unwrap_or(r).replace(" page no ", ":"))
                    .unwrap_or_default();
                pending_record = Some(Pending { object, index, page, mode, owner });
            }
            continue;
        }
        if let Some(rest) = t.strip_prefix("Record lock, heap no ") {
            let heap = rest.split_whitespace().next();
            flush(&mut pending_record, heap, &current, holding, &txns, &mut resources, &mut rows);
        }
        // Everything else is the record's contents, which Culprit doesn't keep.
    }
    flush(&mut pending_record, None, &current, holding, &txns, &mut resources, &mut rows);
    for entry in resources.iter_mut().flat_map(|r| r.holders.iter_mut().chain(r.waiters.iter_mut())) {
        if let Some(trx) = entry.process.strip_prefix("trx:")
            && let Some(t) = txns.iter().find(|t| t.trx.as_deref() == Some(trx))
        {
            entry.process = t.id.clone();
        }
    }

    if txns.is_empty() {
        return Vec::new();
    }
    let id = identity(section, &txns, victim.as_deref(), rows).id();
    let processes = txns
        .into_iter()
        .map(|t| DeadlockProcess {
            victim: victim.as_deref() == Some(t.id.as_str()),
            session: t.thread,
            statement: (!t.statement.is_empty()).then(|| t.statement.join(" ")),
            login: t.user.map(ClientName::from),
            host: t.host.map(ClientName::from),
            id: t.id,
            ..Default::default()
        })
        .collect();
    let mut d = Deadlock::with_id(id, "InnoDB status", at, processes, resources);
    classify_for(deadlock_policy(), &mut d);
    vec![d]
}

/// What InnoDB printed of it, which every reader of its status has: the app, the collector and somebody who pasted it. The
/// clock stays in the server's own time zone, because a pasted text doesn't say which one that is. A row is the place
/// where it's stored, and its contents stay out.
fn identity(section: &str, txns: &[Txn], victim: Option<&str>, rows: Vec<String>) -> DeadlockIdentity {
    let participant = |txn: &Txn| DeadlockParticipant {
        victim: victim == Some(txn.id.as_str()),
        numbers: [("transaction", &txn.trx), ("thread", &txn.thread)]
            .into_iter()
            .filter_map(|(name, number)| Some((name, number.clone()?)))
            .collect(),
    };
    DeadlockIdentity { at: local_time(section), participants: txns.iter().map(participant).collect(), locks: rows }
}

/// A lock line waiting for the record line that says which row (heap number) it is.
struct Pending {
    object: String,
    index: String,
    page: String,
    mode: String,
    /// The transaction id the line names as the lock's owner.
    owner: Option<String>,
}

/// `X locks rec but not gap` → `X (row)`; `X` → `X (row and gap)`; `IX` stays.
fn mode_label(raw: &str) -> String {
    let mut parts = raw.splitn(2, ' ');
    let mode = parts.next().unwrap_or("");
    let rest = parts.next().unwrap_or("");
    // An intention lock (IX, IS) stays bare: the deadlock's classification reads it.
    if rest.contains("rec but not gap") {
        t!("provider.mysql.lock_mode.row", mode = mode)
    } else if rest.contains("gap before rec") {
        t!("provider.mysql.lock_mode.gap", mode = mode)
    } else if rest.contains("insert intention") {
        t!("provider.mysql.lock_mode.insert_intention", mode = mode)
    } else if rest.is_empty() && !mode.starts_with('I') {
        t!("provider.mysql.lock_mode.row_and_gap", mode = mode)
    } else {
        mode.to_string()
    }
}

fn invalid() -> culprit_model::Error {
    culprit_model::error_detail::CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::plan::deadlock::DeadlockPattern;

    #[test]
    fn the_saved_identity_marks_only_the_transaction_in_the_rollback_line() {
        let transactions = [
            Txn { id: "(1)".into(), trx: Some("2321".into()), ..Default::default() },
            Txn { id: "(2)".into(), trx: Some("2322".into()), ..Default::default() },
        ];
        let victims = |victim| {
            let saved = identity(STATUS, &transactions, victim, vec![]);
            saved.participants.into_iter().filter(|one| one.victim).map(|one| one.numbers).collect::<Vec<_>>()
        };
        assert_eq!(victims(Some("(2)")), [vec![("transaction", "2322".to_owned())]]);
        assert!(victims(None).is_empty());
    }

    #[test]
    fn registration_uses_the_supplied_clock_without_guessing_a_time_zone() {
        let clock: ClockWitness = "+02:00".parse().unwrap();
        let found = InnodbStatus.parse(STATUS, Some(clock)).unwrap();
        assert_eq!(found[0].at.as_deref(), Some("2026-10-11T11:48:08Z"));
        assert!(InnodbStatus.parse(STATUS, None).unwrap()[0].at.is_none());
        let transactions = STATUS.split_once("*** (1) TRANSACTION").unwrap().1;
        let excerpt = format!("*** (1) TRANSACTION{transactions}");
        assert_eq!(InnodbStatus.parse(&excerpt, None).unwrap().len(), 1);
    }

    pub(crate) const STATUS: &str = "=====================================
------------------------
LATEST DETECTED DEADLOCK
------------------------
2026-10-11 13:48:08 281472761716480
*** (1) TRANSACTION:
TRANSACTION 2321, ACTIVE 1 sec starting index read
mysql tables in use 1, locked 1
LOCK WAIT 4 lock struct(s), heap size 1128, 2 row lock(s)
MySQL thread id 74, OS thread handle 281472902020864, query id 40650 web-1 app updating
UPDATE customers SET id = id WHERE id = 1

*** (1) HOLDS THE LOCK(S):
RECORD LOCKS space id 6 page no 8 n bits 360 index PRIMARY of table `shop`.`orders` trx id 2321 lock_mode X locks rec but not gap
Record lock, heap no 2 PHYSICAL RECORD: n_fields 10; compact format; info bits 0
 0: len 4; hex 80000001; asc     ;;
 4: len 7; hex 70656e64696e67; asc pending;;


*** (1) WAITING FOR THIS LOCK TO BE GRANTED:
RECORD LOCKS space id 4 page no 6 n bits 280 index PRIMARY of table `shop`.`customers` trx id 2321 lock_mode X locks rec but not gap waiting
Record lock, heap no 2 PHYSICAL RECORD: n_fields 7; compact format; info bits 0
 3: len 21; hex 637573746f6d657230406578616d706c652e636f6d; asc customer0@example.com;;


*** (2) TRANSACTION:
TRANSACTION 2322, ACTIVE 1 sec starting index read
mysql tables in use 1, locked 1
LOCK WAIT 4 lock struct(s), heap size 1128, 2 row lock(s)
MySQL thread id 75, OS thread handle 281472904257280, query id 40651 web-2 app updating
UPDATE orders SET id = id WHERE id = 1

*** (2) HOLDS THE LOCK(S):
RECORD LOCKS space id 4 page no 6 n bits 280 index PRIMARY of table `shop`.`customers` trx id 2322 lock_mode X locks rec but not gap
Record lock, heap no 2 PHYSICAL RECORD: n_fields 7; compact format; info bits 0
 3: len 21; hex 637573746f6d657230406578616d706c652e636f6d; asc customer0@example.com;;


*** (2) WAITING FOR THIS LOCK TO BE GRANTED:
RECORD LOCKS space id 6 page no 8 n bits 360 index PRIMARY of table `shop`.`orders` trx id 2322 lock_mode X locks rec but not gap waiting
Record lock, heap no 2 PHYSICAL RECORD: n_fields 10; compact format; info bits 0
 0: len 4; hex 80000001; asc     ;;

*** WE ROLL BACK TRANSACTION (2)
------------
TRANSACTIONS
------------
Trx id counter 2330
";

    /// MariaDB's layout: each transaction lists the lock it waits for and the locks of the other one it conflicts with.
    const MARIADB_STATUS: &str = "------------------------
LATEST DETECTED DEADLOCK
------------------------
2026-10-11 15:28:06 0xffff807aefe0
*** (1) TRANSACTION:
TRANSACTION 76, ACTIVE 2 sec starting index read
mysql tables in use 1, locked 1
LOCK WAIT 4 lock struct(s), heap size 1120, 2 row lock(s)
MariaDB thread id 45, OS thread handle 281472837283808, query id 40423 localhost app Updating
UPDATE customers SET name = name WHERE id = 1
*** WAITING FOR THIS LOCK TO BE GRANTED:
RECORD LOCKS space id 10 page no 5 n bits 320 index PRIMARY of table `shop`.`customers` trx id 76 lock_mode X locks rec but not gap waiting
Record lock, heap no 2 PHYSICAL RECORD: n_fields 7; compact format; info bits 0
 3: len 21; hex 637573746f6d657230406578616d706c652e636f6d; asc customer0@example.com;;

*** CONFLICTING WITH:
RECORD LOCKS space id 10 page no 5 n bits 320 index PRIMARY of table `shop`.`customers` trx id 75 lock_mode X locks rec but not gap
Record lock, heap no 2 PHYSICAL RECORD: n_fields 7; compact format; info bits 0
 3: len 21; hex 637573746f6d657230406578616d706c652e636f6d; asc customer0@example.com;;


*** (2) TRANSACTION:
TRANSACTION 75, ACTIVE 2 sec starting index read
mysql tables in use 1, locked 1
LOCK WAIT 4 lock struct(s), heap size 1120, 2 row lock(s)
MariaDB thread id 44, OS thread handle 281472964333536, query id 40422 localhost app Updating
UPDATE orders SET status = status WHERE id = 1
*** WAITING FOR THIS LOCK TO BE GRANTED:
RECORD LOCKS space id 12 page no 7 n bits 320 index PRIMARY of table `shop`.`orders` trx id 75 lock_mode X locks rec but not gap waiting
Record lock, heap no 2 PHYSICAL RECORD: n_fields 10; compact format; info bits 0
 4: len 7; hex 70656e64696e67; asc pending;;

*** CONFLICTING WITH:
RECORD LOCKS space id 12 page no 7 n bits 320 index PRIMARY of table `shop`.`orders` trx id 76 lock_mode X locks rec but not gap
Record lock, heap no 2 PHYSICAL RECORD: n_fields 10; compact format; info bits 0
 4: len 7; hex 70656e64696e67; asc pending;;

*** WE ROLL BACK TRANSACTION (1)
------------
TRANSACTIONS
------------
";

    #[test]
    fn native_graph_scope_preserves_quoted_dots_and_escapes_without_reading_statement_labels() {
        let section = "RECORD LOCKS index PRIMARY of table `db.with``quote`.`t.name` trx id 1\nTABLE LOCK table `second`.`tab` trx id 2";
        assert_eq!(native_databases(section).unwrap(), ["db.with`quote".to_owned(), "second".into()].into());
        assert!(native_databases("SELECT 'table `secret`.`data`'").is_err());
        assert!(native_databases("RECORD LOCKS table `unterminated").is_err());
    }

    #[test]
    fn mariadb_deadlocks_attribute_held_locks_by_transaction_id() {
        let found = parse_at(MARIADB_STATUS, None);
        assert_eq!(found.len(), 1);
        let d = &found[0];
        assert_eq!(d.pattern, DeadlockPattern::OppositeOrder);
        assert_eq!(d.objects, vec!["shop.customers".to_string(), "shop.orders".to_string()]);
        let customers = d.resources.iter().find(|r| r.object.as_deref() == Some("shop.customers")).unwrap();
        // Transaction 75 is (2): it holds the customer row that (1) waits for.
        assert_eq!(customers.holders[0].process, "(2)");
        assert_eq!(customers.waiters[0].process, "(1)");
        let victim = d.victim().unwrap();
        assert_eq!(
            (victim.session.as_deref(), victim.statement.as_deref()),
            (Some("45"), Some("UPDATE customers SET name = name WHERE id = 1"))
        );
        assert!(!serde_json::to_string(d).unwrap().contains("customer0@example.com"));
    }

    /// A pasted status has no time zone, and a server in another language has other names for the lock modes.
    #[test]
    fn a_deadlock_has_one_id_whether_its_time_zone_is_known_and_in_every_language() {
        for status in [STATUS, MARIADB_STATUS] {
            let id = |text: &str, at: Option<&str>| parse_at(text, at.map(Into::into)).remove(0).id;
            let pasted = id(status, None);
            assert_eq!(id(status, Some("2026-10-11T11:48:08Z")), pasted);
            assert_eq!(id(latest_section(status).unwrap(), None), pasted);
            assert_eq!(culprit_model::i18n::scope("de", || id(status, None)), pasted);
        }
    }

    /// Everybody may see the ID, so nobody can try values on it.
    #[test]
    fn only_the_servers_own_numbers_make_the_id_of_a_deadlock() {
        for status in [STATUS, MARIADB_STATUS] {
            let id = |text: &str| parse_at(text, None).remove(0).id;
            let other_values = status.replace("WHERE id = 1", "WHERE id = 2").replace("customer0@", "customer1@");
            assert_ne!(other_values, status);
            assert_eq!(id(&other_values), id(status));
            let second = local_time(status).unwrap();
            let later = status.replace(&second, &second.replace("2026-10-11", "2026-10-12"));
            assert_ne!(id(&later), id(status), "transaction numbers can come back");
        }
        let other_transaction = STATUS.replace("2321", "2399");
        assert_ne!(parse_at(&other_transaction, None)[0].id, parse_at(STATUS, None)[0].id);
        let other_victim = STATUS.replace("*** WE ROLL BACK TRANSACTION (2)", "*** WE ROLL BACK TRANSACTION (1)");
        assert_ne!(other_victim, STATUS);
        assert_ne!(parse_at(&other_victim, None)[0].id, parse_at(STATUS, None)[0].id);
    }

    #[test]
    fn the_deadlock_time_is_read_as_local_and_dated_only_when_converted() {
        assert_eq!(local_time(STATUS).as_deref(), Some("2026-10-11 13:48:08"));
        assert_eq!(local_time(MARIADB_STATUS).as_deref(), Some("2026-10-11 15:28:06"));
        assert_eq!(local_time("no deadlock here"), None);
        assert_eq!(
            parse_at(STATUS, Some("2026-10-11T11:48:08Z".into()))[0].at.as_deref(),
            Some("2026-10-11T11:48:08Z")
        );
        assert!(parse_at(STATUS, None)[0].at.is_none());
    }

    #[test]
    fn innodb_status_becomes_an_explained_deadlock_without_row_contents() {
        let found = parse_at(STATUS, None);
        assert_eq!(found.len(), 1);
        let d = &found[0];
        assert_eq!(d.pattern, DeadlockPattern::OppositeOrder);
        assert_eq!(d.objects, vec!["shop.customers".to_string(), "shop.orders".to_string()]);
        assert_eq!(d.resources.len(), 2);
        assert_eq!(d.resources[0].holders[0].mode.as_deref(), Some("X (row)"));
        let victim = d.victim().unwrap();
        assert_eq!(
            (victim.session.as_deref(), victim.statement.as_deref()),
            (Some("75"), Some("UPDATE orders SET id = id WHERE id = 1"))
        );
        assert_eq!((victim.host.as_deref(), victim.login.as_deref()), (Some("web-2"), Some("app")));
        let json = serde_json::to_string(d).unwrap();
        assert!(!json.contains("customer0@example.com"), "row contents must not be kept");
        assert!(parse_at("no deadlock here", None).is_empty());
    }

    #[test]
    fn lock_modes_say_what_they_are_in_english() {
        assert_eq!(mode_label("X locks rec but not gap"), "X (row)");
        assert_eq!(mode_label("X locks gap before rec"), "X (gap)");
        assert_eq!(mode_label("X locks gap before rec insert intention"), "X (gap)");
        assert_eq!(mode_label("X insert intention"), "X (insert intention)");
        assert_eq!(mode_label("S"), "S (row and gap)");
        assert_eq!(mode_label("IX"), "IX");
        assert_eq!(mode_label("AUTO-INC"), "AUTO-INC (row and gap)");
    }
}
