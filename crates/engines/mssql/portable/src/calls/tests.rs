use culprit_model::sql::redact_sql_for_grammar;

pub(crate) fn assert_shown(cases: &[(&str, &str)]) {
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
        ("EXEC ##work 1", "EXEC ##work ?"),
        ("EXEC @rc = dbo.PlaceOrder @n = 4711", "EXEC @rc = dbo.PlaceOrder @n = ?"),
        ("EXEC @name 4711", "EXEC @name ?"),
        (
            "EXEC dbo.PlaceOrder @n = -4711, @who = N'Ada', @at = '2030-05-06', @open = NULL, @total = @sum OUTPUT",
            "EXEC dbo.PlaceOrder @n = -?, @who = '?', @at = '?', @open = ?, @total = @sum OUTPUT",
        ),
        ("EXEC dbo.PlaceOrder DEFAULT, @sum out", "EXEC dbo.PlaceOrder DEFAULT, @sum out"),
        ("EXEC dbo.PlaceOrder 1 WITH RECOMPILE", "EXEC dbo.PlaceOrder ? WITH RECOMPILE"),
        ("(@P1 int)EXEC dbo.PlaceOrder @P1", "(@P1 int)EXEC dbo.PlaceOrder @P1"),
        ("INSERT INTO #late EXEC dbo.OpenOrders 'Ada'", "INSERT INTO #late EXEC dbo.OpenOrders '?'"),
        ("EXEC sp_getapplock @Resource = 'account 7'", "EXEC sp_getapplock @Resource = '?'"),
    ]);
}

/// `EXEC sp_help orders` sends the text `orders`, and so does a word in brackets or double quotes.
#[test]
fn a_word_without_quotes_is_a_value_of_a_call() {
    assert_shown(&[
        ("EXEC dbo.FindCustomer Lovelace", "EXEC dbo.FindCustomer ?"),
        ("EXEC dbo.FindCustomer @name = Lovelace", "EXEC dbo.FindCustomer @name = ?"),
        ("EXEC dbo.FindCustomer N'Ada', @found OUTPUT", "EXEC dbo.FindCustomer '?', @found OUTPUT"),
        ("EXEC dbo.FindCustomer @name = Lovelace, @city = [London]", "EXEC dbo.FindCustomer @name = ?, @city = '?'"),
        (r#"EXEC dbo.FindCustomer "Lovelace""#, "EXEC dbo.FindCustomer '?'"),
        ("EXEC dbo.FindCustomer Ada Lovelace", "EXEC dbo.FindCustomer ? …"),
        ("EXEC dbo.FindCustomer Ada.Lovelace", "EXEC dbo.FindCustomer ? …"),
        ("EXEC dbo.FindCustomer @name = 'Love", "EXEC dbo.FindCustomer @name = …"),
    ]);
}

/// Only a number has a sign. Whatever else stands behind one is no argument, so the rest is hidden.
#[test]
fn a_value_with_a_sign_is_a_number() {
    assert_shown(&[
        ("EXEC dbo.PlaceOrder -4711, +12", "EXEC dbo.PlaceOrder -?, +?"),
        ("EXEC dbo.PlaceOrder @n = +4711", "EXEC dbo.PlaceOrder @n = +?"),
        ("EXEC dbo.FindCustomer -Lovelace", "EXEC dbo.FindCustomer - …"),
        ("EXEC dbo.FindCustomer +'Ada'", "EXEC dbo.FindCustomer + …"),
    ]);
}

#[test]
fn every_call_of_a_batch_is_shown() {
    assert_shown(&[
        ("EXEC dbo.a\nSELECT 1", "EXEC dbo.a\nSELECT ?"),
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
        ("EXEC (@sql)", "EXEC (@sql)"),
        ("EXEC (@sql + N' AND who = ''Ada''')", "EXEC (@sql + '?')"),
        // The same text is a value for any other procedure, and in a text that was opened.
        ("EXEC dbo.log N'SELECT id FROM dbo.orders'", "EXEC dbo.log '?'"),
        ("EXEC sp_executesql N'EXEC sp_executesql N''SELECT 1'''", "EXEC sp_executesql N'EXEC sp_executesql ''?'''"),
    ]);
}

/// A program puts the text together from parts, and SQL Server or Culprit keeps only the beginning of a long one.
#[test]
fn a_value_that_is_cut_in_the_text_of_a_call_is_hidden() {
    assert_shown(&[
        (
            "EXEC ('SELECT 1 FROM dbo.t WHERE who = ''Ad' + @rest + ''' AND id = 7')",
            "EXEC ('SELECT ? FROM dbo.t WHERE who = …' + @rest + '?')",
        ),
        ("EXEC ('SELECT 1 FROM dbo.t WHERE who = \"Ad' + @rest)", "EXEC ('SELECT ? FROM dbo.t WHERE who = …' + @rest)"),
        ("EXEC ('SELECT 1 FROM dbo.t WHERE id = 47' + '11')", "EXEC ('SELECT ? FROM dbo.t WHERE id = ?' + '?')"),
        // Cut in the value, between the two quotes behind it, and behind both.
        ("EXEC ('SELECT 1 FROM dbo.t WHERE who = ''Ad", "EXEC (…"),
        ("EXEC ('SELECT 1 FROM dbo.t WHERE who = ''Ada'", "EXEC ('SELECT ? FROM dbo.t WHERE who = …'"),
        ("EXEC ('SELECT 1 FROM dbo.t WHERE who = ''Ada''", "EXEC (…"),
        ("EXEC sp_executesql N'SELECT 1 FROM dbo.t WHERE who = ''Ad", "EXEC sp_executesql …"),
        (
            "EXEC sp_executesql N'SELECT 1', N'@who char(9)', @who = N'Ad",
            "EXEC sp_executesql N'SELECT ?', N'@who char(9)', @who = …",
        ),
    ]);
}

#[test]
fn only_the_statement_and_its_declaration_are_opened() {
    assert_shown(&[
        (
            "EXEC sp_executesql N'SELECT 1 WHERE @who = 1', N'@who nvarchar(20)', @who = N'Ada'",
            "EXEC sp_executesql N'SELECT ? WHERE @who = ?', N'@who nvarchar(20)', @who = '?'",
        ),
        (
            "EXEC sp_executesql N'SELECT 1', N'@who char(9)', N'Ada L'",
            "EXEC sp_executesql N'SELECT ?', N'@who char(9)', '?'",
        ),
        ("EXEC sp_executesql N'SELECT 1', N'Ada Lovelace'", "EXEC sp_executesql N'SELECT ?', '?'"),
        (
            "EXEC sp_executesql @who = N'Ada Lovelace', @statement = N'SELECT 1'",
            "EXEC sp_executesql @who = '?', @statement = '?'",
        ),
        ("EXEC ('EXEC (''SELECT id FROM dbo.t WHERE who = ''''Ada'''''')')", "EXEC ('EXEC (''?'')')"),
    ]);
}

/// SQL Server takes double quotes for a name or for a text, by a setting of the session.
#[test]
fn double_quotes_in_the_text_of_a_call_follow_the_rule_of_every_statement() {
    let grammar = crate::PROFILE.grammar();
    for statement in [r#"SELECT "Total" FROM "dbo"."t" WHERE who = "Ada""#, r#"UPDATE t SET who = "Ada" WHERE id = 7"#]
    {
        let shown = redact_sql_for_grammar(statement, grammar);
        assert!(!shown.contains("Ada"), "{shown}");
        let call = redact_sql_for_grammar(&format!("EXEC ('{statement}')"), grammar);
        assert_eq!(call, format!("EXEC ('{}')", shown.replace('\'', "''")));
    }
}

/// Another server can have another language. PostgreSQL's text `$$Ada$$` would look like a name here.
#[test]
fn a_statement_for_another_server_is_hidden() {
    assert_shown(&[
        ("EXEC ('SELECT $$Ada$$') AT remote", "EXEC ('?') …"),
        ("EXEC ('SELECT id FROM t WHERE who = ?', 'Ada', 7) AT [remote]", "EXEC ('?', '?', ?) …"),
        ("EXEC ('SELECT 1') AS USER = 'ada' AT remote", "EXEC ('?') …"),
        ("EXEC (@sql) AT remote", "EXEC (@sql) …"),
    ]);
}

#[test]
fn a_comment_in_a_call_is_hidden() {
    assert_shown(&[
        ("EXEC dbo.PlaceOrder /* Ada 4711 */ @n = 5", "EXEC dbo.PlaceOrder /* … */ @n = ?"),
        ("EXEC dbo.PlaceOrder -- for Ada\n/* 4711 */ 5", "EXEC dbo.PlaceOrder -- …\n/* … */ ?"),
        ("EXEC /* Ada */ sp_executesql N'SELECT 1 /* Ada */'", "EXEC /* … */ sp_executesql N'SELECT ? /* … */'"),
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
