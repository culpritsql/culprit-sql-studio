Published AS (
    SELECT * FROM $PUBLISHED
), Membership AS (
    SELECT RangeId, JSONExtractString(Batch,'batch_id') AS BatchId, JSONExtractInt(Batch,'rows') AS ExpectedRows,
        1 AS BatchKnown, ContractId AS PublishedContract, ResourceId AS PublishedResource, ResourceKind AS PublishedKind,
        ManifestSha256 AS PublishedManifest, SchemaDigest AS PublishedSchema,
        OutboxId AS PublishedOutbox, OwnerEpoch AS PublishedEpoch, CaptureSequence AS PublishedSequence,
        ReferencesComplete AS PublishedReferencesComplete
    FROM Published ARRAY JOIN JSONExtractArrayRaw(Batches) AS Batch
    WHERE JSONExtractString(Batch,'table')='$TABLE' AND JSONExtractBool(Batch,'delivery_required')
), Found AS (
    SELECT R.RangeId AS RangeId, R.BatchId AS BatchId, count() AS FoundRows, any(M.ExpectedRows) AS ExpectedRows,
        FoundRows-uniqExact(R.RowOrdinal) AS ConflictingRows,
        countIf(ifNull(M.BatchKnown,0)!=1 OR R.RowOrdinal<=0 OR R.RowOrdinal>M.ExpectedRows
            OR R.ContractId!=M.PublishedContract OR R.ResourceId!=M.PublishedResource OR R.ResourceKind!=M.PublishedKind
            OR R.ManifestSha256!=M.PublishedManifest OR R.SchemaDigest!=M.PublishedSchema
            OR R.OutboxId!=M.PublishedOutbox OR R.OwnerEpoch!=M.PublishedEpoch OR R.CaptureSequence!=M.PublishedSequence
            OR R.ReferencesComplete!=M.PublishedReferencesComplete) AS InvalidRows
    FROM (SELECT DISTINCT $COLUMNS FROM $TABLE WHERE RangeId IN (SELECT RangeId FROM Published)) AS R
    ALL LEFT JOIN Membership AS M ON R.RangeId=M.RangeId AND R.BatchId=M.BatchId
    GROUP BY RangeId,BatchId
), Judged AS (
    SELECT RangeId,BatchId,FoundRows,ExpectedRows,
        sum(ConflictingRows+InvalidRows) OVER (PARTITION BY RangeId) AS WrongRowsInRange
    FROM Found
), Complete AS (
    SELECT RangeId,BatchId,FoundRows FROM Judged WHERE WrongRowsInRange=0 AND FoundRows=ExpectedRows
)
