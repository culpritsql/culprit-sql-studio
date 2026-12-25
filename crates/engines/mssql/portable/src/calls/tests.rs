use culprit_model::sql::redact_sql_for_grammar;

fn assert_shown(cases: &[(&str, &str)]) {
    let grammar = crate::PROFILE.grammar();
    for (sql, expected) in cases {
        let shown = redact_sql_for_grammar(sql, grammar);
        assert_eq!(shown, *expected, "{sql}");
        assert_eq!(redact_sql_for_grammar(&shown, grammar), shown, "{sql}");
    }
}

#[test]
fn a_call_shows_its_procedure_and_its_parameters_and_no_value() {
    assert_shown(&[
        ("EXEC dbo.PlaceOrder @n", "EXEC dbo.PlaceOrder @n"),
        ("EXECUTE dbo.PlaceOrder 4711", "EXECUTE dbo.PlaceOrder ?"),
        ("exec PlaceOrder", "exec PlaceOrder"),
        ("EXEC shop.dbo.PlaceOrder 4711, 'Ada'", "EXEC shop.dbo.PlaceOrder ?, '?'"),
        ("EXEC shop..PlaceOrder 0xFF", "EXEC shop..PlaceOrder ?"),
        ("EXEC [shop].[dbo].[Place Order] N'Ada'", "EXEC [shop].[dbo].[Place Order] '?'"),
        (r#"EXEC "dbo"."Place Order" 1"#, r#"EXEC "dbo"."Place Order" ?"#),
        (r#"EXEC "Place Order" 1"#, r#"EXEC "Place Order" ?"#),
        ("EXEC #work 1", "EXEC #work ?"),
        ("EXEC @rc = dbo.PlaceOrder @n = 4711", "EXEC @rc = dbo.PlaceOrder @n = ?"),
        ("EXEC @name 4711", "EXEC @name ?"),
        (
            "EXEC dbo.PlaceOrder @n = -4711, @who = N'Ada', @at = '2030-05-06', @open = NULL, @total = @sum OUTPUT",
            "EXEC dbo.PlaceOrder @n = -?, @who = '?', @at = '?', @open = ?, @total = @sum OUTPUT",
        ),
        ("EXEC dbo.PlaceOrder DEFAULT, @sum out", "EXEC dbo.PlaceOrder DEFAULT, @sum out"),
        ("EXEC dbo.PlaceOrder 1 WITH RECOMPILE", "EXEC dbo.PlaceOrder ? WITH RECOMPILE"),
        ("(@P1 int)EXEC dbo.PlaceOrder @P1", "(@P1 int)EXEC dbo.PlaceOrder @P1"),
        ("INSERT INTO #open EXEC dbo.OpenOrders 'Ada'", "INSERT INTO #open EXEC dbo.OpenOrders '?'"),
        ("EXEC sp_getapplock @Resource = 'account 7'", "EXEC sp_getapplock @Resource = '?'"),
    ]);
}

/// `EXEC sp_help orders` sends the text `orders`, and so does a word in brackets or double quotes.
#[test]
fn a_word_without_quotes_is_a_value_of_a_call() {
    assert_shown(&[
        ("EXEC dbo.FindCustomer Lovelace", "EXEC dbo.FindCustomer ?"),
        ("EXEC dbo.FindCustomer @name = Lovelace, @city = [London]", "EXEC dbo.FindCustomer @name = ?, @city = '?'"),
        (r#"EXEC dbo.FindCustomer "Lovelace""#, "EXEC dbo.FindCustomer '?'"),
        ("EXEC dbo.FindCustomer Ada Lovelace", "EXEC dbo.FindCustomer ? …"),
        ("EXEC dbo.FindCustomer Ada.Lovelace", "EXEC dbo.FindCustomer ? …"),
        ("EXEC dbo.FindCustomer @name = 'Love", "EXEC dbo.FindCustomer @name = …"),
    ]);
}

#[test]
fn every_call_of_a_batch_is_shown() {
    assert_shown(&[
        ("EXEC dbo.a 1; EXEC dbo.b 'x'; SELECT 1", "EXEC dbo.a ?; EXEC dbo.b '?'; SELECT ?"),
        ("EXEC dbo.a 1\nEXEC @rc = dbo.b 'x'\nSELECT @rc", "EXEC dbo.a ?\nEXEC @rc = dbo.b '?'\nSELECT @rc"),
        ("EXEC dbo.a\nGO\ndbo.b 'x'\nGO\nEXEC dbo.c", "EXEC dbo.a\nGO\ndbo.b '?'\nGO\nEXEC dbo.c"),
        ("DECLARE @rc int; EXEC @rc = dbo.a 1", "DECLARE …; EXEC @rc = dbo.a ?"),
    ]);
}

#[test]
fn the_first_call_of_a_batch_needs_no_lead() {
    assert_shown(&[
        ("dbo.PlaceOrder 4711, @who = 'Ada'", "dbo.PlaceOrder ?, @who = '?'"),
        ("-- nightly 5\n[dbo].[PlaceOrder]", "-- …\n[dbo].[PlaceOrder]"),
        ("sp_help 'dbo.orders'", "sp_help '?'"),
        ("dbo.PlaceOrder 1\nSELECT 2", "dbo.PlaceOrder ?\nSELECT ?"),
        // A single word can be anything, and only the first statement can be such a call.
        ("Lovelace", "…"),
        ("Dear Ada Lovelace", "…"),
        ("retry: SELECT 1", "…"),
        ("SELECT 1; dbo.PlaceOrder 4711", "SELECT ?; …"),
        ("; dbo.PlaceOrder 4711", "; …"),
    ]);
}

#[test]
fn a_statement_that_a_call_runs_is_shown_without_its_values() {
    assert_shown(&[
        (
            "EXEC sp_executesql N'SELECT id FROM dbo.t WHERE who = ''Ada'' AND id = @id', N'@id int, @s char(20)', @id = 7",
            "EXEC sp_executesql N'SELECT id FROM dbo.t WHERE who = ''?'' AND id = @id', N'@id int, @s char(20)', @id = ?",
        ),
        (
            "EXEC sys.sp_executesql @stmt = N'EXEC dbo.PlaceOrder @n = 5', @params = N'@n int = 5', @n = 7",
            "EXEC sys.sp_executesql @stmt = N'EXEC dbo.PlaceOrder @n = ?', @params = '?', @n = ?",
        ),
        ("EXEC sp_executesql @sql, N'@id int', 7", "EXEC sp_executesql @sql, N'@id int', ?"),
        ("EXEC ('DELETE FROM dbo.orders WHERE id = 7')", "EXEC ('DELETE FROM dbo.orders WHERE id = ?')"),
        // Only the first part begins as a statement does. The others can begin in the middle of a value.
        ("EXEC ('SELECT id FROM ' + @table + ' WHERE who = ''Ada''')", "EXEC ('SELECT id FROM ' + @table + '?')"),
        (
            "EXEC (N'SELECT id FROM t WHERE who = ''' + @who + '''')",
            "EXEC (N'SELECT id FROM t WHERE who = …' + @who + '?')",
        ),
        ("EXEC ('SELECT 1') AS USER = 'ada' AT remote", "EXEC ('SELECT ?') …"),
        // The same text is a value for any other procedure, and in a text that was opened.
        ("EXEC dbo.log N'SELECT id FROM dbo.orders'", "EXEC dbo.log '?'"),
        ("EXEC sp_executesql N'EXEC sp_executesql N''SELECT 1'''", "EXEC sp_executesql N'EXEC sp_executesql ''?'''"),
    ]);
}

#[test]
fn a_change_of_the_user_is_no_call() {
    assert_shown(&[
        ("EXECUTE AS USER = 'ada'", "EXECUTE …"),
        ("EXEC AS LOGIN = 'ada'", "EXEC …"),
        ("EXEC option(maxdop 4242)", "EXEC option …"),
        ("EXEC 4711", "EXEC …"),
        ("EXEC", "EXEC"),
    ]);
}
