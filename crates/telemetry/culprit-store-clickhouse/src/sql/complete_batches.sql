Membership AS (
    SELECT RangeId, JSONExtractString(Batch,'batch_id') AS BatchId, JSONExtractInt(Batch,'rows') AS ExpectedRows,
        1 AS BatchKnown, ContractId AS PublishedContract, ResourceId AS PublishedResource, ResourceKind AS PublishedKind,
        ManifestSha256 AS PublishedManifest, SchemaDigest AS PublishedSchema,
        OutboxId AS PublishedOutbox, OwnerEpoch AS PublishedEpoch, CaptureSequence AS PublishedSequence,
        ReferencesComplete AS PublishedReferencesComplete
    FROM $PUBLISHED ARRAY JOIN JSONExtractArrayRaw(Batches) AS Batch
    WHERE JSONExtractString(Batch,'table')='$TABLE' AND JSONExtractBool(Batch,'delivery_required')
), Found AS (
    SELECT R.RangeId AS RangeId, R.BatchId AS BatchId, count() AS StoredRows, uniqExact(R.RowOrdinal) AS FoundRows, any(M.ExpectedRows) AS ExpectedRows,
        countIf(ifNull(M.BatchKnown,0)!=1 OR R.RowOrdinal<=0 OR R.RowOrdinal>M.ExpectedRows
            OR R.ContractId!=M.PublishedContract OR R.ResourceId!=M.PublishedResource OR R.ResourceKind!=M.PublishedKind
            OR R.ManifestSha256!=M.PublishedManifest OR R.SchemaDigest!=M.PublishedSchema
            OR R.OutboxId!=M.PublishedOutbox OR R.OwnerEpoch!=M.PublishedEpoch OR R.CaptureSequence!=M.PublishedSequence
            OR R.ReferencesComplete!=M.PublishedReferencesComplete) AS InvalidRows
    FROM (SELECT RangeId,BatchId,RowOrdinal,ContractId,ResourceId,ResourceKind,ManifestSha256,SchemaDigest,OutboxId,OwnerEpoch,CaptureSequence,ReferencesComplete FROM $TABLE WHERE RangeId IN (SELECT RangeId FROM $PUBLISHED)) AS R
    ALL LEFT JOIN Membership AS M ON R.RangeId=M.RangeId AND R.BatchId=M.BatchId
    GROUP BY RangeId,BatchId
), Judged AS (
    SELECT RangeId,BatchId,FoundRows,ExpectedRows,
        sum(InvalidRows+(StoredRows>FoundRows AND (RangeId,BatchId) IN (
            SELECT RangeId,BatchId FROM (SELECT DISTINCT $COLUMNS FROM $TABLE WHERE (RangeId,BatchId,RowOrdinal) IN (
                SELECT RangeId,BatchId,RowOrdinal FROM $TABLE WHERE RangeId IN (SELECT RangeId FROM $PUBLISHED) GROUP BY RangeId,BatchId,RowOrdinal HAVING count()>1
            )) GROUP BY RangeId,BatchId,RowOrdinal HAVING count()>1
        ))) OVER (PARTITION BY RangeId) AS WrongRowsInRange
    FROM Found
), Complete AS (
    SELECT RangeId,BatchId,FoundRows FROM Judged WHERE WrongRowsInRange=0 AND FoundRows=ExpectedRows
)
