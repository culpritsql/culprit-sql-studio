//! What every engine can have is proven on each product where it can open, or a list says why not. A proof on one of them
//! says nothing about the others: each has its own driver, its own statements and its own words for who is responsible.
use super::{shared_without_a_proof::SHARED_WITHOUT_A_PROOF, *};
use crate::source_host::tests::monitoring::at_a_real_server::AT_A_REAL_SERVER;

type Kinds = &'static [(&'static str, &'static str, &'static [&'static str])];

/// What another product of the same engine shows, and this one doesn't.
const NOT_HERE: Kinds = &[("mariadb", "MariaDB has no table with the rows of its log.", &["LoggedFailure"])];
/// An extension. The collector reads its server like any other of this product.
const PART_OF: &[(&str, &str)] = &[("timescale", "postgres")];

fn each(list: Kinds) -> impl Iterator<Item = (&'static str, &'static str)> {
    list.iter().flat_map(|(product, why, kinds)| {
        assert!(!why.is_empty());
        kinds.iter().map(|kind| (*product, *kind))
    })
}

/// Each product with the kinds that a read of its engine opens there.
fn can_open() -> BTreeSet<(&'static str, &'static str)> {
    let mut found = BTreeSet::new();
    for engine in culprit_portable_roster::builtin_roster().engines() {
        let Ok(registration) = registry::registration(engine.id()) else { continue };
        let reads = registration.questions().shared;
        let opens = |trigger: &SharedTrigger| !reads(*trigger).opened_by.iter().all(|opener| opener.opens_nothing());
        for kind in SharedTrigger::ALL.iter().copied().filter(opens).map(SharedTrigger::name) {
            found.extend(engine.spec().products().iter().map(|product| (product.id, kind)));
        }
    }
    for (part, whole) in PART_OF {
        let of =
            |product: &str| found.iter().filter(|(one, _)| *one == product).map(|(_, kind)| *kind).collect::<Vec<_>>();
        assert_eq!(of(part), of(whole), "{part}");
        found.retain(|(product, _)| product != part);
    }
    for pair in each(NOT_HERE) {
        assert!(found.remove(&pair), "nothing opens {pair:?}, so it needs no reason");
    }
    found
}

#[test]
fn a_kind_that_every_engine_can_have_is_proven_on_each_product_or_says_why_not() {
    let at_the_wire = AT_THE_WIRE.iter().flat_map(|(engine, troubles)| at_the_wire::asked(engine, troubles()));
    let shared = at_the_wire.filter(|trouble| SharedTrigger::NAMES.contains(&trouble.kind));
    // One kind can have several proofs: a deadlock in a log is a logged failure too.
    let shared: BTreeSet<_> = shared.map(|trouble| (trouble.product, trouble.kind)).collect();
    let of_sql_server = SharedTrigger::ALL.iter().copied().filter(|trigger| is_seen(*trigger));
    let mut known: Vec<_> = shared.into_iter().collect();
    known.extend(of_sql_server.map(|trigger| (culprit_mssql_portable::PRIMARY_PRODUCT.id, trigger.name())));
    known.extend(AT_A_REAL_SERVER.iter().map(|(product, kind, _)| (*product, *kind)));
    known.extend(each(SHARED_WITHOUT_A_PROOF));
    known.sort_unstable();
    assert_eq!(known, can_open().into_iter().collect::<Vec<_>>(), "proven or on the list, and what can open");
}
