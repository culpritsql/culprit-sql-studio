use super::*;
use crate::reads::{
    Flavor,
    capture::recipes::rights,
    session::{Rec, Value},
};
use culprit_model::{
    Error, ErrorCode,
    coverage::HiddenRows,
    error::{DeclaredRight, Held::*},
};

fn login(lines: &[&str]) -> Grants {
    let row = |line: &&str| Rec::from_values(vec![("Grants for small@localhost", Value::from(*line))]);
    Grants::of_answer(Ok(lines.iter().map(row).collect()), "shop")
}

fn held(lines: &[&str]) -> [Held; 2] {
    let login = login(lines);
    ["SELECT", "TRIGGER"].map(|right| login.held(right))
}

/// What MySQL 5.7 and 8.4 and MariaDB 10.11 answered, beside how many of two triggers the login saw.
#[test]
fn a_login_has_what_the_server_says_about_the_whole_database() {
    const NOBODY: &str = "GRANT USAGE ON *.* TO `small`@`localhost`";
    for (seen, lines) in [
        (0, &[NOBODY][..]),
        (0, &["GRANT USAGE ON *.* TO 'small'@'localhost' IDENTIFIED BY PASSWORD '*A ON B TO C'"]),
        (2, &[NOBODY, "GRANT EVENT, TRIGGER ON `shop`.* TO `small`@`localhost`"]),
        (1, &[NOBODY, "GRANT TRIGGER ON `shop`.`orders` TO `small`@`localhost`"]),
        (2, &["GRANT EVENT, TRIGGER ON *.* TO `small`@`localhost`"]),
        (2, &[NOBODY, "GRANT EVENT, TRIGGER ON `sh%`.* TO `small`@`localhost`"]),
        (2, &[NOBODY, "GRANT TRIGGER ON \"shop\".* TO \"small\"@\"localhost\""]),
        // Through a role, on MySQL and on MariaDB.
        (2, &[NOBODY, "GRANT TRIGGER ON `shop`.* TO `small`@`localhost`", "GRANT `reader`@`%` TO `small`@`localhost`"]),
        (2, &["GRANT `reader` TO `small`@`localhost`", NOBODY, "GRANT EVENT, TRIGGER ON `shop`.* TO `reader`"]),
        (0, &[NOBODY, "GRANT `on * to`@`%` TO `small`@`localhost`"]),
        (0, &[NOBODY, "GRANT EVENT, TRIGGER ON `shoppen`.* TO `small`@`localhost`"]),
    ] {
        assert_eq!(held(lines), [No, if seen == 2 { Yes } else { No }], "{lines:?}");
    }
    let every = "GRANT ALL PRIVILEGES ON `shop`.* TO `small`@`localhost`";
    assert_eq!(held(&[NOBODY, every]), [Yes, Yes]);
}

#[test]
fn a_right_that_is_taken_back_or_answered_by_two_lines_is_not_simply_there() {
    let every = "GRANT SELECT, TRIGGER ON *.* TO `small`@`localhost`";
    assert_eq!(held(&[every, "REVOKE SELECT ON `shop`.* FROM `small`@`localhost`"]), [No, Yes]);
    assert_eq!(held(&[every, "REVOKE SELECT ON `other`.* FROM `small`@`localhost`"]), [Yes, Yes]);
    // The server takes the line with the name and looks at no other.
    let both = ["GRANT SELECT ON `shop`.* TO `small`@`localhost`", "GRANT TRIGGER ON `sh%`.* TO `small`@`localhost`"];
    assert_eq!(held(&both), [Yes, NotKnown]);
}

#[test]
fn without_an_answer_that_can_be_read_no_right_counts_as_missing() {
    let nothing = Grants::of_answer(Err::<Vec<Rec>, _>(Error::new(ErrorCode::Timeout, "too slow")), "shop");
    assert_eq!((nothing.held("TRIGGER"), held(&[])), (NotKnown, [NotKnown; 2]));
    let strange = "ALLOW TRIGGER ON `shop`.* TO `small`@`localhost`";
    assert_eq!(held(&[strange]), [NotKnown; 2]);
    assert_eq!(held(&[strange, "GRANT SELECT ON *.* TO `small`@`localhost`"]), [Yes, NotKnown]);
}

#[test]
fn a_pattern_stands_for_the_names_that_the_server_takes_it_for() {
    for (pattern, name, fits) in [
        ("sh%", "shop", true),
        ("%", "", true),
        ("sh_p", "shop", true),
        ("sh_p", "shp", false),
        (r"sh\_p", "shop", false),
        (r"sh\_p", "sh_p", true),
        ("%op%", "shoppen", true),
        ("%o", "shop", false),
        ("s%o%p", "shoop", true),
    ] {
        assert_eq!(matches(pattern, name), fits, "{pattern} {name}");
    }
    assert_eq!((literal(r"sh\_p").as_deref(), literal("sh_p")), (Some("sh_p"), None));
}

/// How many of three procedures each login saw: MySQL 8.4 and 5.7, then MariaDB 10.11.
fn hidden(login: &Grants, needs: &[DeclaredRight], flavor: Flavor) -> Option<HiddenRows> {
    HiddenRows::of(needs, flavor.platforms(), |right| login.held(right))
}

#[test]
fn a_procedure_needs_a_right_of_its_own() {
    for (seen, line) in [
        (3, "GRANT SELECT ON *.* TO `small`@`localhost`"),
        (0, "GRANT SELECT ON `shop`.* TO `small`@`localhost`"),
        (3, "GRANT SHOW_ROUTINE ON *.* TO `small`@`localhost`"),
        (3, "GRANT SELECT ON `mysql`.`proc` TO `small`@`localhost`"),
        (3, "GRANT EXECUTE ON `shop`.* TO `small`@`localhost`"),
        (3, "GRANT ALTER ROUTINE ON `shop`.* TO `small`@`localhost`"),
        (0, "GRANT SELECT ON `shop`.`proc` TO `small`@`localhost`"),
    ] {
        let login = login(&[line]);
        for (flavor, right) in [(Flavor::Mysql, "SHOW_ROUTINE"), (Flavor::Mariadb, "SELECT ON mysql.proc")] {
            let lacks = (seen == 0).then_some(HiddenRows::Lacks(right));
            assert_eq!(hidden(&login, rights::ROUTINES, flavor), lacks, "{line}");
        }
    }
    let nothing = Grants::default();
    let not_known = Some(HiddenRows::NotKnown("SHOW_ROUTINE"));
    assert_eq!(hidden(&nothing, rights::ROUTINES, Flavor::Mysql), not_known);
    assert_eq!(hidden(&nothing, rights::PROCESS, Flavor::Mysql), None, "the server refuses that read");
}

/// MariaDB 10.6 and 11.8 list every foreign key to all of these logins, and its rules only to those that may do more than
/// read the table.
#[test]
fn the_rules_of_a_foreign_key_need_more_than_the_right_to_read_the_table() {
    for (seen, has) in [
        (false, "SELECT"),
        (false, "SELECT, EXECUTE, EVENT, LOCK TABLES"),
        (true, "SHOW VIEW"),
        (true, "SELECT, TRIGGER"),
        (true, "SELECT, REFERENCES"),
        (true, "SELECT, INSERT, UPDATE"),
        (true, "ALL PRIVILEGES"),
    ] {
        let login = login(&[&format!("GRANT {has} ON `shop`.* TO `small`@`localhost`")]);
        let lacks = (!seen).then_some(HiddenRows::Lacks("SHOW VIEW"));
        assert_eq!(hidden(&login, rights::FOREIGN_KEYS, Flavor::Mariadb), lacks, "{has}");
    }
    let reads = login(&["GRANT SELECT ON `shop`.* TO `small`@`localhost`"]);
    assert_eq!(hidden(&reads, rights::FOREIGN_KEYS, Flavor::Mysql), None);
}
