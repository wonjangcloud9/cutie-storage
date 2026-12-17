package main

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// Keep the protected version in the stopped database for independent boto3 verification.
func checkRetention(ctx context.Context, client *s3.Client) {
	bucket, key := aws.String("retention-sdk"), aws.String("records/receipt")
	must(client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: bucket, ObjectLockEnabledForBucket: aws.Bool(true)}))
	enc := must(client.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{Bucket: bucket})).ServerSideEncryptionConfiguration
	require(len(enc.Rules) == 1 && enc.Rules[0].ApplyServerSideEncryptionByDefault.SSEAlgorithm == "AES256", "default encryption")
	must(client.PutBucketEncryption(ctx, &s3.PutBucketEncryptionInput{Bucket: bucket, ServerSideEncryptionConfiguration: enc}))
	active := must(client.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{Bucket: bucket})).ServerSideEncryptionConfiguration.Rules[0]
	require(active.BucketKeyEnabled != nil && !*active.BucketKeyEnabled, "explicit encryption")
	must(client.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: bucket}))
	buckets := must(client.ListBuckets(ctx, &s3.ListBucketsInput{Prefix: bucket}))
	require(len(buckets.Buckets) == 1 && aws.ToString(buckets.Buckets[0].Name) == *bucket, "bucket listing")
	require(must(client.GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: bucket})).LocationConstraint == "", "location")
	require(must(client.GetBucketAbac(ctx, &s3.GetBucketAbacInput{Bucket: bucket})).AbacStatus.Status == "Disabled", "ABAC")
	require(must(client.GetBucketDefaultStorageClass(ctx, &s3.GetBucketDefaultStorageClassInput{Bucket: bucket})).DefaultStorageClassConfiguration.DefaultStorageClass == "STANDARD", "default storage class")
	require(must(client.GetBucketRequestPayment(ctx, &s3.GetBucketRequestPaymentInput{Bucket: bucket})).Payer == "BucketOwner", "payer")
	require(must(client.GetBucketAccelerateConfiguration(ctx, &s3.GetBucketAccelerateConfigurationInput{Bucket: bucket})).Status == "", "acceleration")

	rule := types.LifecycleRule{ID: aws.String("pending"), Status: "Enabled", Filter: &types.LifecycleRuleFilter{Prefix: aws.String("records/")},
		AbortIncompleteMultipartUpload: &types.AbortIncompleteMultipartUpload{DaysAfterInitiation: aws.Int32(7)}}
	must(client.PutBucketLifecycleConfiguration(ctx, &s3.PutBucketLifecycleConfigurationInput{Bucket: bucket,
		LifecycleConfiguration: &types.BucketLifecycleConfiguration{Rules: []types.LifecycleRule{rule}}}))
	rules := must(client.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{Bucket: bucket})).Rules
	require(len(rules) == 1 && aws.ToString(rules[0].ID) == "pending" && rules[0].Status == "Enabled" &&
		aws.ToString(rules[0].Filter.Prefix) == "records/" && aws.ToInt32(rules[0].AbortIncompleteMultipartUpload.DaysAfterInitiation) == 7, "lifecycle rule")
	must(client.DeleteBucketLifecycle(ctx, &s3.DeleteBucketLifecycleInput{Bucket: bucket}))
	_, err := client.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{Bucket: bucket})
	var api smithy.APIError
	require(errors.As(err, &api) && api.ErrorCode() == "NoSuchLifecycleConfiguration", "deleted lifecycle")

	must(client.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{Bucket: bucket, VersioningConfiguration: &types.VersioningConfiguration{Status: "Enabled"}}))
	require(must(client.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: bucket})).Status == "Enabled", "versioning")
	route := &types.ReplicationConfiguration{Role: aws.String("arn:aws:iam::123456789012:role/Copy"), Rules: []types.ReplicationRule{{
		ID: aws.String("archive"), Status: "Enabled", Prefix: aws.String("docs/"), Destination: &types.Destination{Bucket: aws.String("arn:aws:s3:::backup-documents")},
	}}}
	must(client.PutBucketReplication(ctx, &s3.PutBucketReplicationInput{Bucket: bucket, ReplicationConfiguration: route}))
	getRoute := &s3.GetBucketReplicationInput{Bucket: bucket}
	config := must(client.GetBucketReplication(ctx, getRoute)).ReplicationConfiguration
	require(aws.ToString(config.Role) == *route.Role && len(config.Rules) == 1 && aws.ToString(config.Rules[0].Prefix) == "docs/" && aws.ToString(config.Rules[0].Destination.Bucket) == "arn:aws:s3:::backup-documents", "replication")
	must(client.DeleteBucketReplication(ctx, &s3.DeleteBucketReplicationInput{Bucket: bucket}))
	_, err = client.GetBucketReplication(ctx, getRoute)
	require(errors.As(err, &api) && api.ErrorCode() == "ReplicationConfigurationNotFoundError", "removed replication")
	cfg := &types.ObjectLockConfiguration{ObjectLockEnabled: "Enabled", Rule: &types.ObjectLockRule{
		DefaultRetention: &types.DefaultRetention{Mode: "COMPLIANCE", Days: aws.Int32(1)}}}
	must(client.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{Bucket: bucket, ObjectLockConfiguration: cfg}))
	lock := must(client.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{Bucket: bucket})).ObjectLockConfiguration
	require(lock.ObjectLockEnabled == "Enabled" && aws.ToInt32(lock.Rule.DefaultRetention.Days) == 1, "lock")
	saved := must(client.PutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: key, ServerSideEncryption: types.ServerSideEncryptionAes256, ChecksumAlgorithm: types.ChecksumAlgorithmCrc32c, Body: bytes.NewReader([]byte("receipt"))}))
	require(saved.ServerSideEncryption == "AES256", "encrypted PUT")
	v := saved.VersionId
	must(client.DeleteBucketEncryption(ctx, &s3.DeleteBucketEncryptionInput{Bucket: bucket}))
	reset := must(client.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{Bucket: bucket})).ServerSideEncryptionConfiguration.Rules[0]
	require(reset.BucketKeyEnabled == nil && reset.ApplyServerSideEncryptionByDefault.SSEAlgorithm == "AES256", "encryption reset")
	require(aws.ToString(v) != "", "version")
	current := must(client.ListObjects(ctx, &s3.ListObjectsInput{Bucket: bucket})).Contents
	require(len(current) == 1 && aws.ToString(current[0].Key) == *key && aws.ToInt64(current[0].Size) == 7, "object listing")
	history := must(client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: bucket})).Versions
	require(len(history) == 1 && aws.ToString(history[0].VersionId) == *v && aws.ToBool(history[0].IsLatest), "version listing")
	owner := must(client.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: bucket})).Owner
	require(aws.ToString(owner.ID) != "" && *current[0].Owner.ID == *owner.ID && *history[0].Owner.ID == *owner.ID, "list owner")
	page := must(client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: bucket}))
	require(page.Contents[0].Owner == nil, "default V2 owner")
	page = must(client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: bucket, FetchOwner: aws.Bool(true)}))
	require(*page.Contents[0].Owner.ID == *owner.ID, "V2 owner")
	get := &s3.GetObjectRetentionInput{Bucket: bucket, Key: key, VersionId: v}
	require(must(client.GetObjectRetention(ctx, get)).Retention.Mode == "COMPLIANCE", "inherited retention")
	until := time.Now().UTC().Truncate(time.Second).Add(48 * time.Hour)
	must(client.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{Bucket: bucket, Key: key, VersionId: v, Retention: &types.ObjectLockRetention{Mode: "COMPLIANCE", RetainUntilDate: &until}}))
	shorter := until.Add(-time.Hour)
	_, err = client.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{Bucket: bucket, Key: key, VersionId: v,
		BypassGovernanceRetention: aws.Bool(true), Retention: &types.ObjectLockRetention{Mode: "COMPLIANCE", RetainUntilDate: &shorter}})
	require(errors.As(err, &api) && api.ErrorCode() == "AccessDenied", "shortened compliance retention")
	retained := must(client.GetObjectRetention(ctx, get)).Retention
	require(retained.Mode == "COMPLIANCE" && until.Equal(*retained.RetainUntilDate), "retention extension")
	must(client.PutObjectLegalHold(ctx, &s3.PutObjectLegalHoldInput{Bucket: bucket, Key: key, VersionId: v, LegalHold: &types.ObjectLockLegalHold{Status: "ON"}}))
	require(must(client.GetObjectLegalHold(ctx, &s3.GetObjectLegalHoldInput{Bucket: bucket, Key: key, VersionId: v})).LegalHold.Status == "ON", "hold")
	_, err = client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: bucket, Key: key, VersionId: v, BypassGovernanceRetention: aws.Bool(true)})
	require(errors.As(err, &api) && api.ErrorCode() == "AccessDenied", "retention bypass")
	marker := must(client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: bucket, Key: key}))
	pages := s3.NewListObjectVersionsPaginator(client, &s3.ListObjectVersionsInput{Bucket: bucket, MaxKeys: aws.Int32(1)})
	first := must(pages.NextPage(ctx))
	require(len(first.DeleteMarkers) == 1 && *first.NextVersionIdMarker == *marker.VersionId && *first.NextKeyMarker == *key && pages.HasMorePages(), "version marker")
	older := must(pages.NextPage(ctx))
	require(!pages.HasMorePages() && len(older.Versions) == 1 && *older.Versions[0].VersionId == *v && !aws.ToBool(older.Versions[0].IsLatest), "held version page")
	item := older.Versions[0]
	require(len(item.ChecksumAlgorithm) == 1 && item.ChecksumAlgorithm[0] == "CRC32C" && item.ChecksumType == "FULL_OBJECT", "version digest")
	must(client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: bucket, Key: key, VersionId: marker.VersionId}))
}
