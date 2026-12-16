package main

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

func checkBatch(ctx context.Context, client *s3.Client) {
	bucket, key := aws.String("batch-hybrid"), aws.String("결산 + <&>")
	held := must(client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: bucket, Key: key}))
	remove := must(client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: bucket, Key: aws.String("remove")}))
	locked := types.ObjectIdentifier{Key: key, VersionId: held.VersionId}
	result := must(client.DeleteObjects(ctx, &s3.DeleteObjectsInput{Bucket: bucket,
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{locked,
			{Key: aws.String("remove"), ETag: aws.String("stale")}, {Key: key, ETag: held.ETag}}}}))
	require(len(result.Errors) == 2 && len(result.Deleted) == 1, "mixed batch")
	require(aws.ToString(result.Errors[0].Code) == "AccessDenied" && aws.ToString(result.Errors[0].VersionId) == aws.ToString(held.VersionId), "held version")
	require(aws.ToString(result.Errors[1].Code) == "PreconditionFailed", "stale ETag")
	marker := result.Deleted[0]
	require(aws.ToString(marker.Key) == *key && aws.ToBool(marker.DeleteMarker) && aws.ToString(marker.DeleteMarkerVersionId) != "", "delete marker")

	quiet := must(client.DeleteObjects(ctx, &s3.DeleteObjectsInput{Bucket: bucket, ChecksumAlgorithm: types.ChecksumAlgorithmCrc32c,
		Delete: &types.Delete{Quiet: aws.Bool(true), Objects: []types.ObjectIdentifier{
			{Key: key, VersionId: marker.DeleteMarkerVersionId}, locked}}}))
	require(len(quiet.Deleted) == 0 && len(quiet.Errors) == 1 && aws.ToString(quiet.Errors[0].Code) == "AccessDenied", "quiet batch")
	final := must(client.DeleteObjects(ctx, &s3.DeleteObjectsInput{Bucket: bucket, ChecksumAlgorithm: types.ChecksumAlgorithmCrc64nvme,
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{{Key: aws.String("remove"), VersionId: remove.VersionId}}}}))
	require(len(final.Errors) == 0 && len(final.Deleted) == 1 && aws.ToString(final.Deleted[0].VersionId) == aws.ToString(remove.VersionId), "permanent delete")
	_, err := client.DeleteObjects(ctx, &s3.DeleteObjectsInput{Bucket: aws.String("protected"),
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{{Key: aws.String("keep")}}}})
	var api smithy.APIError
	require(errors.As(err, &api) && api.ErrorCode() == "AccessDenied", "protected bucket")
}
