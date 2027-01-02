use super::*;
use std::slice::from_ref;

fn hash(schema: Option<&str>) -> StatementId {
    StatementId::HashOnly { hash: "0A".into(), schema: schema.map(Into::into) }
}

fn text(name: &str, schema: Option<&str>) -> StatementId {
    StatementId::HashAndText { hash: "0A".into(), schema: schema.map(Into::into), text_digest: name.into() }
}

fn goes_on(id: &StatementId) -> FollowedAs {
    FollowedAs::Statement { id: id.clone() }
}

const SEVERAL: FollowedAs = FollowedAs::OneOfSeveral;

/// How each of these reads follows its statements. Each read is an hour of its own.
fn hours(reads: &[&[StatementId]]) -> Vec<BTreeMap<StatementId, FollowedAs>> {
    let mut hours = Vec::<BTreeMap<_, _>>::new();
    for read in reads {
        let known = KnownStatements::of(hours.iter().rev().flat_map(BTreeMap::clone));
        hours.push(follow(&read.iter().collect::<Vec<_>>(), &known));
    }
    hours
}

/// How the last read follows its statements, in their order.
fn last(reads: &[&[StatementId]]) -> Vec<FollowedAs> {
    let last = hours(reads).pop().unwrap();
    reads.last().unwrap().iter().map(|id| last[id].clone()).collect()
}

#[test]
fn a_statement_goes_on_when_its_text_comes_or_goes() {
    let (by_hash, one) = (hash(None), text("one", None));
    assert_eq!(last(&[from_ref(&by_hash)]), [goes_on(&by_hash)]);
    assert_eq!(last(&[from_ref(&by_hash), from_ref(&one)]), [goes_on(&by_hash)]);
    assert_eq!(last(&[from_ref(&one), from_ref(&by_hash)]), [goes_on(&one)]);
    // An hour without it changes nothing.
    assert_eq!(last(&[from_ref(&by_hash), &[], &[one]]), [goes_on(&by_hash)]);
}

#[test]
fn a_hash_belongs_to_nobody_once_it_can_be_two_statements() {
    let (by_hash, one, two) = (hash(None), text("one", None), text("two", None));
    let both = [one.clone(), two.clone()];
    assert_eq!(last(&[&both, from_ref(&by_hash)]), [SEVERAL]);
    assert_eq!(last(&[&both[..1], &both[1..], from_ref(&by_hash)]), [SEVERAL]);
    // Both came after it, so it can be either of them.
    assert_eq!(last(&[from_ref(&by_hash), &both]), both.each_ref().map(goes_on));
    // The first text took it over. The second one is another statement, and from then on the hash can be both.
    assert_eq!(last(&[from_ref(&by_hash), &both[..1], &both[1..]]), [goes_on(&two)]);
    assert_eq!(last(&[from_ref(&by_hash), &both[..1], &both[1..], &both[..1]]), [goes_on(&by_hash)]);
    assert_eq!(last(&[from_ref(&by_hash), &both[..1], &both[1..], from_ref(&by_hash)]), [SEVERAL]);
    // One read has both, and later the hash alone is still not the other one.
    let next_to_it = [one.clone(), by_hash.clone()];
    assert_eq!(last(&[&next_to_it]), [goes_on(&one), SEVERAL]);
    assert_eq!(last(&[&next_to_it, &[by_hash]]), [SEVERAL]);
}

#[test]
fn names_in_another_schema_mean_another_statement() {
    let (sales, stock) = (Some("sales"), Some("stock"));
    let of_sales = text("one", sales);
    assert_eq!(last(&[from_ref(&of_sales), &[hash(stock)]]), [goes_on(&hash(stock))]);
    assert_eq!(last(&[from_ref(&of_sales), &[hash(sales)]]), [goes_on(&of_sales)]);
    assert_eq!(last(&[from_ref(&of_sales), &[hash(None)]]), [goes_on(&of_sales)]);
    // Only one of the two says enough.
    assert_eq!(last(&[from_ref(&of_sales), &[hash(sales), hash(None)]]), [goes_on(&of_sales), SEVERAL]);
    // The schema of the first one took the hash over, so another schema can't have it too.
    assert_eq!(last(&[&[hash(None)], &[hash(sales)], &[hash(stock)]]), [goes_on(&hash(stock))]);
    let without_hash = |schema: &str| StatementId::Text { schema: schema.into(), text_digest: "one".into() };
    assert_eq!(last(&[&[without_hash("sales")], &[without_hash("stock")]]), [goes_on(&without_hash("stock"))]);
}

/// Every order in which four hours can name up to two statements each.
#[test]
fn one_statement_stays_one_and_two_stay_two_in_every_order() {
    let sales = Some("sales");
    let ids = [hash(None), hash(sales), text("one", sales), text("two", sales)];
    let pairs = (0..ids.len()).flat_map(|one| (one + 1..ids.len()).map(move |other| vec![one, other]));
    let reads: Vec<Vec<_>> = std::iter::once(vec![])
        .chain((0..ids.len()).map(|one| vec![one]))
        .chain(pairs)
        .map(|read| read.into_iter().map(|at: usize| ids[at].clone()).collect())
        .collect();
    let mut orders = 0;
    for order in 0..reads.len().pow(4) {
        let order: Vec<_> = (0..4).map(|hour| &reads[order / reads.len().pow(hour) % reads.len()][..]).collect();
        let hours = hours(&order);
        let mut texts = BTreeMap::<_, BTreeSet<_>>::new();
        for hour in &hours {
            let certain: Vec<_> = hour.values().filter(|followed| **followed != SEVERAL).collect();
            assert_eq!(certain.iter().collect::<BTreeSet<_>>().len(), certain.len(), "two of one read: {order:?}");
            for (id, followed) in hour.iter().filter(|(id, _)| has_text(id)) {
                texts.entry(id).or_default().insert(followed);
            }
        }
        assert!(texts.values().all(|followed| followed.len() == 1), "a text has one ID: {order:?}");
        assert_eq!(texts.values().collect::<BTreeSet<_>>().len(), texts.len(), "no two texts share one: {order:?}");
        // Whatever is known of it in each hour, there was never a sign of another one.
        let named: Vec<_> = order.iter().copied().flatten().collect();
        let is_one = named.iter().all(|one| named.iter().all(|other| can_be(one, other)));
        if is_one && order.iter().all(|read| read.len() < 2) {
            let followed: BTreeSet<_> = hours.iter().flat_map(BTreeMap::values).collect();
            assert!(followed.len() < 2 && !followed.contains(&SEVERAL), "one statement: {order:?}");
            orders += 1;
        }
    }
    assert!(orders > 400, "{orders} orders are about one statement");
}

#[test]
fn no_two_statements_have_the_same_name_in_an_id() {
    let ids = [
        hash(None),
        hash(Some("sales")),
        text("one", None),
        text("two", None),
        text("one", Some("sales")),
        StatementId::Text { schema: "sales".into(), text_digest: "one".into() },
    ];
    let key = |id, followed: &FollowedAs| subject_key(id, followed).unwrap();
    let all: BTreeSet<_> = ids.iter().flat_map(|id| [key(id, &goes_on(id)), key(id, &SEVERAL)]).collect();
    assert_eq!(all.len(), 2 * ids.len());
    assert!(key(&ids[0], &goes_on(&ids[0])).starts_with("0A-"));
    // What it's called in this hour doesn't matter.
    assert_eq!(key(&ids[2], &goes_on(&ids[0])), key(&ids[0], &goes_on(&ids[0])));
}

/// The ranking shows the statements that share a hash as candidates for one and the same.
#[test]
fn only_statements_with_the_same_hash_are_hard_to_tell_apart() {
    let without_hash = |name: &str| StatementId::Text { schema: "app".into(), text_digest: name.into() };
    let another = StatementId::HashOnly { hash: "0B".into(), schema: None };
    assert!(shares_hash(&hash(None), &text("one", None)) && shares_hash(&text("one", None), &text("two", None)));
    assert!(!shares_hash(&hash(None), &another));
    assert!(!shares_hash(&without_hash("one"), &without_hash("two")));
    assert!(!shares_hash(&without_hash("one"), &hash(None)) && !shares_hash(&hash(None), &without_hash("one")));
}
