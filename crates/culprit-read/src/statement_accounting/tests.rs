use super::*;

#[test]
fn a_statement_that_used_up_its_own_time_is_told_from_one_that_the_whole_read_cut_off() {
    let most = Some(Duration::from_millis(1_000));
    for (elapsed_ms, statement_timeout, limit) in [
        (999.0, most, TimeLimit::Capture),
        (1_000.0, most, TimeLimit::Statement),
        (1_001.0, most, TimeLimit::Statement),
        (1_001.0, None, TimeLimit::Capture),
    ] {
        assert_eq!(reached_limit(elapsed_ms, statement_timeout), limit, "{elapsed_ms} {statement_timeout:?}");
    }
}
