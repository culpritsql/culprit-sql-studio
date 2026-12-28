//! Tests against a real server. dev/smoke-providers.py starts it: one node for the first two modules, a cluster of three
//! for the last.
mod cluster_tests;
mod database_tests;
mod native_tests;

use crate::yugabyte::YugabyteBinding;
