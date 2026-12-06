//! A single seeded catalog batch on an independently admitted nonce-owned client.
use super::OwnedSourceFixture;
use crate::{
    conn::SessionKind,
    test_support::{config, connect, owned_case},
};
use culprit_model::Result;

impl OwnedSourceFixture {
    pub async fn prepare_catalog(&self) -> Result<()> {
        const SETUP: &str = "/* culprit fixture */
        EXEC(N'CREATE SCHEMA culprit_catalog_native');
        CREATE TABLE culprit_catalog_native.parent(id int NOT NULL PRIMARY KEY,CONSTRAINT native_parent_check CHECK(id>0));
        CREATE TABLE culprit_catalog_native.child(id int NOT NULL PRIMARY KEY,parent_id int NOT NULL,
            CONSTRAINT native_child_parent FOREIGN KEY(parent_id) REFERENCES culprit_catalog_native.parent(id));
        CREATE TABLE culprit_catalog_native.heap(id int NOT NULL);
        CREATE PARTITION FUNCTION culprit_native_function(int) AS RANGE RIGHT FOR VALUES(10);
        CREATE PARTITION SCHEME culprit_native_scheme AS PARTITION culprit_native_function ALL TO([PRIMARY]);
        CREATE TABLE culprit_catalog_native.partitioned(id int NOT NULL PRIMARY KEY CLUSTERED) ON culprit_native_scheme(id);
        EXEC(N'CREATE TRIGGER culprit_catalog_native.child_trigger ON culprit_catalog_native.child AFTER INSERT AS BEGIN SET NOCOUNT ON; END');";
        let mut client = connect(
            &config(self.port, &self.database, self.password().expose_secret(), "native-catalog-fixture-setup"),
            SessionKind::User,
        )
        .await?;
        let result = crate::conn::query(&mut client, SETUP).await.map_err(crate::conn::map_error);
        let retired = owned_case::retire(client).await;
        result?;
        retired
    }
}
