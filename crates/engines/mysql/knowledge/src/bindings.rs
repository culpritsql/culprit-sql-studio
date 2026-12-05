//! Publish the declarations this engine owns. Referenced types have their own writers.

use crate::galera::{ClusterHealth, MariadbGaleraMetadata, MariadbGaleraPoint};
use crate::innodb_purge::{InnodbPurgeBacklog, InnodbPurgeReading};
use crate::innodb_waits::{InnodbWait, InnodbWaitInterval, InnodbWaitReading};
use ts_rs::{Config, TS};

#[test]
fn export_engine_declarations() {
    let Some(directory) = std::env::var_os("CULPRIT_MYSQL_KNOWLEDGE_EXPORT_DIR") else { return };
    let config = Config::from_env().with_out_dir(directory);
    ClusterHealth::export(&config).unwrap();
    MariadbGaleraMetadata::export(&config).unwrap();
    MariadbGaleraPoint::export(&config).unwrap();
    InnodbPurgeBacklog::export(&config).unwrap();
    InnodbPurgeReading::export(&config).unwrap();
    InnodbWait::export(&config).unwrap();
    InnodbWaitInterval::export(&config).unwrap();
    InnodbWaitReading::export(&config).unwrap();
}
