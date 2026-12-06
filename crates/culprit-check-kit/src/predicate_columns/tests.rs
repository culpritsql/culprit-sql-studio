use super::{PredicateColumns, is_value, predicate_columns};

#[test]
fn postgres_predicates() {
    let p = predicate_columns("(customer_id = $1)");
    assert_eq!(p.equality, vec!["customer_id"]);
    let p = predicate_columns("(((status)::text = 'open'::text) AND (created_at > (now() - '7 days'::interval)))");
    assert_eq!(p.equality, vec!["status"]);
    assert_eq!(p.range, vec!["created_at"]);
    let p = predicate_columns("(o.customer_id = c.id)");
    assert!(p.equality.is_empty());
}

#[test]
fn sql_server_predicates() {
    let p = predicate_columns(
        "[shop].[dbo].[Orders].[CustomerId] as [m].[CustomerId]=[@P1] AND [shop].[dbo].[Orders].[CreatedAt] as [m].[CreatedAt]>=[@P2]",
    );
    assert_eq!(p.equality, vec!["CustomerId"]);
    assert_eq!(p.range, vec!["CreatedAt"]);
    let p = predicate_columns("[shop].[dbo].[Users].[TenantId]=CONVERT_IMPLICIT(uniqueidentifier,[@P1],0)");
    assert_eq!(p.equality, vec!["TenantId"]);
}

// A function of parameters and constants is a value (the planted shipped_at range on SQL Server), and a function of
// a column isn't.
#[test]
fn a_function_of_values_is_a_value() {
    let p = predicate_columns(
        "[culprit_demo].[shop].[orders].[shipped_at]>=dateadd(day,[@P1],'2026-01-01 00:00:00.000') AND \
         [culprit_demo].[shop].[orders].[shipped_at]<dateadd(day,[@P2],'2026-01-01 00:00:00.000')",
    );
    assert_eq!(p.range, vec!["shipped_at"]);
    assert_eq!(predicate_columns("(total > COALESCE($1, 0))").range, vec!["total"]);
    assert_eq!(predicate_columns("(`o`.`created_at` > DATE_SUB(?, INTERVAL ? DAY))").range, vec!["created_at"]);
    assert_eq!(predicate_columns("([o].[due]>dateadd(day,(1),[o].[created_at]))"), PredicateColumns::default());
    assert_eq!(predicate_columns("(name = upper(other_name))"), PredicateColumns::default());
}

// An index on one branch of an OR can't find the other branch's rows, and a default b-tree can't seek not-equal,
// NOT, a pattern starting with a wildcard, or PostgreSQL's LIKE.
#[test]
fn only_conditions_an_index_can_seek_name_columns() {
    let p = predicate_columns("((status)::text = 'open'::text) OR (priority > 3)");
    assert_eq!(p, PredicateColumns::default());
    let p = predicate_columns("[db].[dbo].[t].[status]='open' OR [db].[dbo].[t].[priority]>(3)");
    assert_eq!(p, PredicateColumns::default());
    // A condition every row meets still counts next to an OR.
    let p = predicate_columns("((customer_id = $1) AND ((status = 'open') OR (priority > 3)))");
    assert_eq!(p.equality, vec!["customer_id"]);
    assert!(p.range.is_empty());
    // Parentheses decide: `a OR (b AND c)` requires nothing of every row.
    let p = predicate_columns("((a = 1) OR ((b = 2) AND (c = 3)))");
    assert_eq!(p, PredicateColumns::default());
    // The false flag: a cast of the column to date hides it from an index on it, like date(created_at) would.
    let p = predicate_columns("((created_at)::date = $1)");
    assert!(p.equality.is_empty() && p.range.is_empty(), "{p:?}");
    let p = predicate_columns("((amount)::integer > 10) AND (created_at > '2026-01-01'::date) AND (id = $1::bigint)");
    assert_eq!((p.equality, p.range), (vec!["id".to_string()], vec!["created_at".to_string()]));
    let p = predicate_columns("((status)::text <> 'closed'::text)");
    assert_eq!(p, PredicateColumns::default());
    let p = predicate_columns("((email)::text ~~ 'abc%'::text)");
    assert_eq!(p, PredicateColumns::default());
    let p = predicate_columns("(NOT (customer_id = $1))");
    assert_eq!(p, PredicateColumns::default());
    let p = predicate_columns("(shop.orders.status not in ('a','b'))");
    assert_eq!(p, PredicateColumns::default());
    // SQL Server and MySQL seek a LIKE with a fixed start, never one that starts with a wildcard.
    let p = predicate_columns("[db].[dbo].[t].[email] like N'abc%'");
    assert_eq!(p.range, vec!["email"]);
    let p = predicate_columns("[db].[dbo].[t].[email] like N'%abc'");
    assert_eq!(p, PredicateColumns::default());
    // MySQL: typed literals, BETWEEN and the null-safe equal.
    let p = predicate_columns(
        "((shop.orders.status = 'shipped') and (shop.orders.created_at >= TIMESTAMP'2026-09-05 00:00:00'))",
    );
    assert_eq!((p.equality, p.range), (vec!["status".to_string()], vec!["created_at".to_string()]));
    let p = predicate_columns("(shop.o.total between 10 and 20) and (shop.o.customer_id <=> 11272)");
    assert_eq!((p.equality, p.range), (vec!["customer_id".to_string()], vec!["total".to_string()]));
    // Quoted text is never taken apart, even when a literal on the left contains an operator.
    let p = predicate_columns("(note = 'a OR b') AND (kind = 'x <> y') AND ('a > b' = tag)");
    assert_eq!(p.equality, vec!["note", "kind", "tag"]);
}

// A staging SQL Server reading: a Key Lookup's residual on a column qualified by a database whose name has hyphens
// read as a call of values (`app` minus …), so the lookups that found nothing lost their reading and their fix.
#[test]
fn a_column_qualified_by_a_hyphenated_database_is_a_column() {
    let p = predicate_columns(
        "[app-db-01].[app].[call_sessions].[conversation_id]=CONVERT_IMPLICIT(uniqueidentifier,[@par2],0)",
    );
    assert_eq!(p.equality, vec!["conversation_id"]);
    // A call of values stays a value, with or without its parentheses.
    assert!(is_value("dateadd(day,@P1,'2026-01-01')") && is_value("dateadd day,@P1,'2026-01-01'"));
}
