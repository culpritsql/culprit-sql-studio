use super::*;

fn shown(batch: &str) -> String {
    let payload = batch_payload(batch);
    assert!(payload.is_valid(), "the digest belongs to the text that is shown");
    payload.whole_text().unwrap().to_owned()
}

/// SQL Server 2017 to 2025 answer each of these with 207, 213, 243, 4104, 4121, 8144 or 10709, or take it, and keep the
/// text of the batch. `{v}` is the value of a person.
const PLACES: &[&str] = &[
    "SELECT 1 FROM people WHERE name = {v}",
    "SELECT 1 FROM people WHERE name = {v} AND id = 1",
    "SELECT 1 FROM people WHERE name <> {v} ORDER BY id",
    "SELECT 1 FROM people WHERE id = 1 AND name >= {v}",
    "SELECT 1 FROM people WHERE name IN ({v})",
    "SELECT 1 FROM people WHERE name IN ('a', {v}, 'b')",
    "SELECT 1 FROM people WHERE name LIKE {v}",
    "SELECT 1 FROM people WHERE name BETWEEN {v} AND {v}",
    "INSERT INTO people (id, name) VALUES (7, {v})",
    "INSERT people VALUES (7, {v})",
    "INSERT INTO people (name, id) VALUES ({v}, 7)",
    "INSERT INTO people (id, name) VALUES (7, {v}), (8, 'Bob')",
    "INSERT INTO people (id, name) VALUES (8, 'Bob'), (7, {v})",
    "INSERT INTO people (id, name) SELECT 7, {v}",
    "INSERT INTO people (id, name) SELECT 7, {v} UNION SELECT id, name FROM old_people",
    "INSERT INTO people (name) SELECT {v} FROM old_people",
    "INSERT INTO people SELECT id, {v} FROM old_people UNION ALL SELECT id, {v} FROM others",
    "INSERT INTO people WITH (TABLOCK) (name) SELECT {v} FROM old_people",
    "INSERT INTO people (TABLOCK) (name) SELECT {v} FROM old_people",
    "INSERT TOP (5) INTO people (name) SELECT {v} FROM old_people",
    "INSERT INTO people (name) OUTPUT inserted.id SELECT {v} FROM old_people",
    "INSERT INTO people (name) OUTPUT inserted.id, {v} INTO log (id, note) SELECT id, {v} FROM old_people",
    "WITH old AS (SELECT id FROM old_people) INSERT INTO people (name) SELECT {v} FROM old",
    "WITH old AS (SELECT {v} AS name FROM old_people) INSERT INTO people (name) SELECT name FROM old",
    "INSERT INTO people (name) SELECT o.name FROM (SELECT {v} AS name FROM old_people) o",
    "SELECT {v} INTO #t FROM old_people",
    "SELECT {v} WHERE 1 IS DISTINCT FROM 2",
    "SELECT id, {v} INTO #t FROM old_people",
    "SELECT id, 1 + {v} FROM people",
    "SELECT upper({v}), id FROM people",
    "CREATE TABLE #t(id int) SET @x = dbo.greet({v})",
    "CREATE TABLE #t(id int) DECLARE @x varchar(50) = dbo.greet({v})",
    "CREATE TABLE #t(id int) IF dbo.greet({v}) = 'x' SELECT 1",
    "ALTER TABLE people ADD note int WHILE dbo.greet({v}) = 'x' BREAK",
    "CREATE TABLE #t(id int) PRINT dbo.greet({v})",
    "CREATE FUNCTION dbo.f(@a int) RETURNS varchar(50) AS BEGIN RETURN dbo.greet({v}) END",
    "CREATE TABLE #t(id int) EXECUTE dbo.note {v}",
    "UPDATE people SET name = {v} WHERE id = 1",
    "UPDATE people SET id = 1, name = {v}",
    "DELETE FROM people WHERE name = {v}",
    "SELECT 1 FROM people p JOIN orders o ON o.person = p.id WHERE p.name = {v}",
    "SELECT upper({v})",
    "SELECT {v}",
    "SELECT id, CASE WHEN id = 1 THEN {v} ELSE {v} END FROM people",
    "SELECT id FROM people WHERE dbo.greet({v}) = name",
    "SELECT dbo.greet({v}) FROM people",
    "SELECT id FROM people WITH ({v})",
    "SELECT id FROM people WITH (NOLOCK, {v})",
    "SELECT id FROM people ({v})",
    "SELECT id FROM people OPTION (MAXDOP 1, {v})",
    "EXEC dbo.add_person {v}",
    "EXEC dbo.add_person 7, {v}",
    "EXEC dbo.add_person @name = {v}",
    "EXEC note {v}",
    "EXEC note @name = {v}",
    "EXEC @result = dbo.note {v}",
    "EXEC note @id OUTPUT, {v}",
    "note {v}",
    "SELECT TOP ({v}) 1 FROM people",
    "DECLARE @seen varchar(50) = {v}",
    "SET @seen = {v}",
    "BEGIN TRAN; UPDATE people SET name = {v}; SELECT 1",
    "IF EXISTS (SELECT 1 FROM people WHERE name = {v}) SELECT id FROM people",
    "MERGE people t USING old_people s ON s.id = t.id WHEN MATCHED THEN UPDATE SET name = {v};",
];

#[test]
fn a_value_without_quotes_is_hidden_wherever_it_can_stand() {
    let values = [
        "Canary",
        "Canary.Mary",
        "Canary.Mary(1)",
        "Canary.Mary.Smith",
        "www.canary.example.com",
        "canary.mary@example.com",
        "canary@example",
        "Canary-Mary",
        "Canary - Mary",
        "Canary/Mary",
        "Canary & Mary",
        "canary::Mary",
        "canary::Mary(1)",
        "Canary*2",
        "~canary",
        "+40 * canary",
    ];
    let leaks =
        |text: &str| ["canary", "mary", "smith", "example"].iter().any(|part| text.to_lowercase().contains(part));
    for place in PLACES {
        for value in values {
            let text = shown(&place.replace("{v}", value));
            assert!(!leaks(&text), "{value} in {place}: {text}");
        }
    }
    for lists in
        ["INSERT INTO people VALUES (7, {v})", "SELECT 1 FROM people WHERE name IN ({v})", "SELECT dbo.greet({v})"]
    {
        for value in ["Canary, Mary", "40, canary, 7", "(Canary), Mary"] {
            let text = shown(&lists.replace("{v}", value));
            assert!(!leaks(&text), "{value} in {lists}: {text}");
        }
    }
}

/// A SELECT shows its columns only if it's sure that it fills nothing, and a parenthesis only if it's sure that it has
/// columns. So no word before one of them can show the value, also none that nobody thought of.
#[test]
fn no_word_before_it_makes_a_value_readable() {
    let hints = [
        "(TABLOCK)",
        "WITH (TABLOCK)",
        "TOP (5)",
        "OUTPUT inserted.id",
        "OUTPUT inserted.id INTO log (id)",
        "people",
        "'x'",
    ];
    let known =
        [&CLAUSES[..], &CONDITIONS, &BEFORE_A_VALUE, &BEFORE_VALUES, &NEUTRAL, crate::mssql_statement_keywords()];
    let words: BTreeSet<_> = known.concat().into_iter().chain(hints).collect();
    let hidden = |text: String| {
        let text = shown(&text.replace("{v}", "Canary"));
        assert!(!text.contains("Canary"), "{text}");
    };
    for word in &words {
        for place in PLACES {
            for (at, _) in place.match_indices("SELECT") {
                hidden(format!("{} {word} {}", &place[..at], &place[at..]));
            }
        }
        hidden(format!("INSERT {word} people SELECT {{v}} FROM old_people"));
        hidden(format!("INSERT INTO people (name) {word} (SELECT {{v}} FROM old_people)"));
        if !BEFORE_A_NAME_WITH_COLUMNS.contains(word) {
            hidden(format!("CREATE TABLE #t(id int) {word} dbo.greet({{v}})"));
            hidden(format!("ALTER TABLE people ADD note int {word} dbo.greet(7, {{v}})"));
        }
    }
}

#[test]
fn a_batch_keeps_its_tables_and_the_shape_of_its_conditions() {
    for (batch, expected) in [
        (
            "BEGIN TRAN; UPDATE dbo.orders SET status = @p1, total = total + 5 WHERE id = 7",
            "BEGIN TRAN; UPDATE dbo.orders SET status = @p1, total = … + ? WHERE id = ?",
        ),
        (
            "SELECT o.id, SUM(l.price) AS total FROM dbo.orders o JOIN lines AS l ON o.id = l.order_id \
             WHERE o.status = 'open' AND l.added > DATEADD(DAY, -7, GETDATE()) GROUP BY o.id, o.name ORDER BY o.id DESC",
            "SELECT o.id, SUM(l.price) AS total FROM dbo.orders o JOIN lines AS l ON o.id = l.order_id \
             WHERE o.status = '?' AND l.added > DATEADD(…, -?, GETDATE()) GROUP BY o.id, o.name ORDER BY o.id DESC",
        ),
        (
            "INSERT INTO [dbo].[orders] (id, [name]) VALUES (@id, 'x')",
            "INSERT INTO [dbo].[orders] (id, [name]) VALUES (@id, '?')",
        ),
        (
            "WITH late AS (SELECT id FROM orders) DELETE FROM lines WHERE order_id IN (SELECT late.id FROM late)",
            "WITH late AS (SELECT … FROM orders) DELETE FROM lines WHERE order_id IN (SELECT late.id FROM late)",
        ),
        (
            "ALTER TABLE dbo.orders ADD note varchar(50) NULL; CREATE INDEX by_note ON dbo.orders (note) INCLUDE (id)",
            "ALTER TABLE dbo.orders ADD note varchar(50) ?; CREATE INDEX by_note ON dbo.orders (…) INCLUDE (…)",
        ),
        (
            "CREATE TABLE dbo.lines (id int, order_id int REFERENCES dbo.orders (id) ON DELETE SET NULL, PRIMARY KEY (id, order_id))",
            "CREATE TABLE dbo.lines (id int, order_id int REFERENCES dbo.orders (…) ON DELETE SET ?, PRIMARY KEY (…, …))",
        ),
        (
            "INSERT INTO lines WITH (TABLOCK) (id, name) SELECT l.id, l.name FROM old_lines l",
            "INSERT INTO lines WITH (TABLOCK) (id, name) SELECT l.id, l.name FROM old_lines l",
        ),
        (
            "INSERT INTO old (id, name) SELECT o.id, o.name FROM orders o WHERE closed = 1; SELECT id, name, 2 * price AS cost FROM old",
            "INSERT INTO old (id, name) SELECT o.id, o.name FROM orders o WHERE closed = ?; SELECT id, name, ? * … AS … FROM old",
        ),
        ("SELECT *, o.*, id FROM orders o", "SELECT *, o.*, id FROM orders o"),
        ("BEGIN TRAN; SELECT id, name FROM orders", "BEGIN TRAN; SELECT id, name FROM orders"),
        // The two limits.
        ("SELECT Mary FROM people WHERE Mary = name", "SELECT Mary FROM people WHERE Mary = …"),
        ("EXEC dbo.close_order @id = 7, @by = @user", "EXEC dbo.close_order @id = ?, @by = @user"),
        (
            "SELECT id FROM orders, lines l WHERE lines.id = l.id AND orders.id BETWEEN l.low AND l.high",
            "SELECT id FROM orders, lines l WHERE lines.id = l.id AND orders.id BETWEEN l.low AND l.high",
        ),
        (
            "SELECT id FROM orders WITH (NOLOCK, INDEX(1)) WHERE id = [other] OPTION (RECOMPILE, MAXDOP 1)",
            "SELECT id FROM orders WITH (NOLOCK, INDEX(?)) WHERE id = [other] OPTION (RECOMPILE, MAXDOP 1)",
        ),
        (
            "SELECT id FROM orders, lines WHERE orders.id = lines.order_id",
            "SELECT id FROM orders, lines WHERE orders.id = lines.order_id",
        ),
        // A SELECT in the place of a table has a name of its own.
        (
            "SELECT id FROM (SELECT id FROM orders) o WHERE o.id = o.other",
            "SELECT id FROM (SELECT … FROM orders) o WHERE o.id = o.other",
        ),
        (
            "UPDATE orders SET id = 7 OUTPUT deleted.id, inserted.id WHERE id = 8",
            "UPDATE orders SET id = ? OUTPUT deleted.id, inserted.id WHERE id = ?",
        ),
        // A column isn't a table, so it doesn't make a value of the same name readable.
        ("INSERT INTO people (id, mary) VALUES (7, mary.smith)", "INSERT INTO people (id, mary) VALUES (?, …)"),
        ("SELECT @@TRANCOUNT", "SELECT @@TRANCOUNT"),
        ("", ""),
    ] {
        assert_eq!(shown(batch), expected);
    }
}

#[test]
fn masking_twice_changes_nothing() {
    let once = shown("SELECT id FROM people p WHERE p.name = Mary.Smith AND p.id IN (Mary, 7) AND p.id = p.other");
    assert_eq!(once, "SELECT id FROM people p WHERE p.name = … AND p.id IN (…, ?) AND p.id = p.other");
    assert_eq!(mask_names_that_can_be_values(&once), once);
}

#[test]
fn a_text_that_cannot_be_read_shows_nothing() {
    assert_eq!(mask_names_that_can_be_values("SELECT 'open"), "…");
}
