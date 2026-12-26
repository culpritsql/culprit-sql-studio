use super::changes_object;

#[test]
fn a_definition_changes_the_object_that_it_names() {
    for batch in [
        "ALTER PROCEDURE dbo.close_day @day date AS SELECT 1",
        "-- release 12\nalter proc [dbo].[Close_Day] AS SELECT 1",
        "CREATE OR ALTER PROCEDURE dbo.close_day AS SELECT 1",
        "ALTER FUNCTION dbo . close_day() RETURNS int AS BEGIN RETURN 1 END",
        "ALTER TRIGGER dbo.close_day ON dbo.days AFTER INSERT AS SELECT 1",
        "CREATE VIEW dbo.close_day AS SELECT 1 AS one",
        // What Culprit shows of it.
        "ALTER PROCEDURE dbo.close_day …",
    ] {
        assert!(changes_object(batch, "dbo.close_day"), "{batch}");
    }
}

#[test]
fn a_table_can_be_changed_anywhere_in_the_batch() {
    for batch in [
        "ALTER TABLE dbo.orders ADD note int NULL",
        "SET XACT_ABORT ON; IF COL_LENGTH('dbo.orders', 'note') IS NULL ALTER TABLE [dbo].[orders] ADD note int NULL",
        "TRUNCATE TABLE dbo.lines TRUNCATE TABLE dbo.orders",
    ] {
        assert!(changes_object(batch, "dbo.orders"), "{batch}");
    }
}

/// Each of these would name the wrong object, or one that nobody can tell from another.
#[test]
fn nothing_else_counts_as_a_change_of_the_object() {
    for batch in [
        "ALTER TABLE orders ADD note int NULL",
        "ALTER TABLE sales.orders ADD note int NULL",
        "ALTER TABLE archive.dbo.orders ADD note int NULL",
        "ALTER TABLE dbo.orders.note ADD note int NULL",
        "ALTER TABLE dbo.orders_old ADD note int NULL",
        "UPDATE dbo.orders SET note = 1",
        "EXEC dbo.orders",
        "EXEC (N'ALTER TABLE dbo.orders ADD note int NULL')",
        "/* ALTER TABLE dbo.orders */ SELECT 1",
        "ALTER INDEX ALL ON dbo.orders REBUILD",
        "ALTER PROCEDURE dbo.grow AS ALTER TABLE dbo.orders ADD note int NULL",
        "ALTER PROCEDURE grow AS ALTER TABLE dbo.orders ADD note int NULL",
        "SELECT 1; ALTER PROCEDURE dbo.orders AS SELECT 1",
        "ALTER TABLE",
        "ALTER TABLE dbo.orders ADD note varchar(9) DEFAULT 'open",
        "",
    ] {
        assert!(!changes_object(batch, "dbo.orders"), "{batch}");
    }
}
