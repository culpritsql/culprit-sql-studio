//! A single seeded catalog batch on an independently admitted nonce-owned client.
use super::OwnedSourceFixture;
use crate::{
    conn::SessionKind,
    test_support::{connect, owned_case},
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
        EXEC(N'CREATE TRIGGER culprit_catalog_native.child_trigger ON culprit_catalog_native.child AFTER INSERT AS BEGIN SET NOCOUNT ON; END');
        CREATE TABLE culprit_catalog_native.unindexed(id int NOT NULL PRIMARY KEY,customer int NOT NULL,note char(200) NOT NULL);
        INSERT culprit_catalog_native.unindexed(id,customer,note)
        SELECT n,n%1000,'' FROM (SELECT TOP(20000) ROW_NUMBER() OVER(ORDER BY a.object_id) AS n
            FROM sys.all_columns a CROSS JOIN sys.all_columns b) numbers;
        DECLARE @notes int;
        -- A statement with only one possible plan gets no suggestion, so this one joins and groups.
        SELECT @notes=COUNT(*) FROM (SELECT o.note FROM culprit_catalog_native.unindexed w
            JOIN culprit_catalog_native.unindexed o ON o.id=w.id WHERE w.customer=7 GROUP BY o.note) notes;";
        let mut client =
            connect(&self.connection_config(&self.database, "native-catalog-fixture-setup"), SessionKind::User).await?;
        let result = crate::conn::query(&mut client, SETUP).await.map_err(crate::conn::map_error);
        let retired = owned_case::retire(client).await;
        result?;
        retired
    }
}
