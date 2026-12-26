Membership AS (
    SELECT RangeId, Batch.batch_id AS BatchId, Batch.rows AS ExpectedRows,
        1 AS BatchKnown, ContractId AS PublishedContract, ResourceId AS PublishedResource, ResourceKind AS PublishedKind,
        ManifestSha256 AS PublishedManifest, SchemaDigest AS PublishedSchema,
        OutboxId AS PublishedOutbox, OwnerEpoch AS PublishedEpoch, CaptureSequence AS PublishedSequence,
        ReferencesComplete AS PublishedReferencesComplete
    FROM $PUBLISHED ARRAY JOIN JSONExtract(Batches,'Array(Tuple(table String,batch_id String,rows Int64,delivery_required Bool))') AS Batch
    WHERE Batch.table='$TABLE' AND Batch.delivery_required
), Complete AS (
    SELECT R.RangeId AS RangeId, R.BatchId AS BatchId, uniqExact(R.RowOrdinal) AS FoundRows,
        countIf(ifNull(M.BatchKnown,0)!=1 OR R.RowOrdinal<=0 OR R.RowOrdinal>M.ExpectedRows
            OR R.ContractId!=M.PublishedContract OR R.ResourceId!=M.PublishedResource OR R.ResourceKind!=M.PublishedKind
            OR R.ManifestSha256!=M.PublishedManifest OR R.SchemaDigest!=M.PublishedSchema
            OR R.OutboxId!=M.PublishedOutbox OR R.OwnerEpoch!=M.PublishedEpoch OR R.CaptureSequence!=M.PublishedSequence
            OR R.ReferencesComplete!=M.PublishedReferencesComplete) AS InvalidRows
    FROM (SELECT RangeId,BatchId,RowOrdinal,ContractId,ResourceId,ResourceKind,ManifestSha256,SchemaDigest,OutboxId,OwnerEpoch,CaptureSequence,ReferencesComplete FROM $TABLE WHERE RangeId IN $AMONG) AS R
    ALL LEFT JOIN Membership AS M ON R.RangeId=M.RangeId AND R.BatchId=M.BatchId
    GROUP BY RangeId,BatchId
    QUALIFY FoundRows=any(M.ExpectedRows) AND sum(InvalidRows+(count()>FoundRows AND (RangeId,BatchId) IN (
        SELECT RangeId,BatchId FROM (SELECT DISTINCT $COLUMNS FROM $TABLE WHERE (RangeId,BatchId,RowOrdinal) IN (
            SELECT RangeId,BatchId,RowOrdinal FROM $TABLE WHERE RangeId IN $AMONG GROUP BY RangeId,BatchId,RowOrdinal HAVING count()>1
        )) GROUP BY RangeId,BatchId,RowOrdinal HAVING count()>1
    ))) OVER (PARTITION BY RangeId)=0
)
