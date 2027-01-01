//! ClickHouse says only for how many whole seconds it has run. So a collector that names a start by a mark can give it two
//! names. Each test has a start where that happened, and polls that come at every tenth of a second.
//!
//! The two starts just before a mark had two incidents as long as the name was the first mark after the start. The two
//! starts two seconds before had them when the name kept two seconds to it, so they stop anybody who tries that again.
use super::*;
use clickhouse::BesideAMark;

macro_rules! opens_one_incident {
    ($($test:ident: $start:ident;)+) => {
        $(
            #[tokio::test(start_paused = true)]
            async fn $test() {
                let trouble = clickhouse::long_request_beside_a_mark(BesideAMark::$start);
                let problems = at_the_wire::problems_of(&CLICKHOUSE, trouble).await;
                assert!(problems.is_empty(), "{}", problems.join("\n\n"));
            }
        )+
    };
}

opens_one_incident! {
    a_clickhouse_server_that_started_just_before_a_half_minute: SERVER;
    a_clickhouse_server_that_started_two_seconds_before_one: SERVER_TWO_SECONDS_EARLIER;
    a_clickhouse_request_that_began_just_before_a_quarter_of_a_minute: REQUEST;
    a_clickhouse_request_that_began_two_seconds_before_one: REQUEST_TWO_SECONDS_EARLIER;
}
