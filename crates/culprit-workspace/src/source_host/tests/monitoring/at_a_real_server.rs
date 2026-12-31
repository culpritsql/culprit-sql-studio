//! The incidents that open and end in a running collector at a real server, where a test reads the page for who is named. The
//! list has the test itself, so it can't keep a proof that is gone.
use super::{mysql_native_tests, native_tests, yugabyte_native_tests};

/// The product, the kind and the test. MySQL's tests run once at each of the two products.
pub(in crate::source_host::tests) const AT_A_REAL_SERVER: &[(&str, &str, fn())] = &[
    (
        "postgres",
        "LockWait",
        native_tests::normal_builtin_pg_incident_resolves_at_the_real_default_cadence_and_retains_the_original_answer,
    ),
    (
        "mysql",
        "LockWait",
        mysql_native_tests::normal_builtin_mysql_incident_resolves_at_the_real_default_cadence_and_retains_the_original_answer,
    ),
    (
        "mariadb",
        "LockWait",
        mysql_native_tests::normal_builtin_mysql_incident_resolves_at_the_real_default_cadence_and_retains_the_original_answer,
    ),
    (
        "yugabyte",
        "LockWait",
        yugabyte_native_tests::normal_builtin_yugabyte_row_wait_names_who_had_the_row_and_who_waited_for_it,
    ),
];
