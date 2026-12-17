// Exercise the unmodified Go SDK over the hybrid-only test endpoint.
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sync/atomic"
	"time"

	"fmt"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/s3/transfermanager"
	tmtypes "github.com/aws/aws-sdk-go-v2/feature/s3/transfermanager/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func require(ok bool, msg string) {
	if !ok {
		panic(msg)
	}
}

func read(out *s3.GetObjectOutput) []byte {
	defer out.Body.Close()
	return must(io.ReadAll(out.Body))
}

func managed(ctx context.Context, client *s3.Client, bucket *string, data []byte) {
	manager := transfermanager.New(client)
	key := aws.String("managed-stream")
	// Hide the source length and seek support to exercise automatic multipart splitting.
	source := struct{ io.Reader }{bytes.NewReader(data)}
	result := must(manager.UploadObject(ctx, &transfermanager.UploadObjectInput{Bucket: bucket, Key: key, Body: source}))
	var checks []byte
	for start := 0; start < len(data); start += 8 << 20 {
		checks = binary.BigEndian.AppendUint32(checks, crc32.ChecksumIEEE(data[start:min(start+8<<20, len(data))]))
	}
	expected := base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint32(nil, crc32.ChecksumIEEE(checks))) + "-5"
	require(aws.ToString(result.ChecksumCRC32) == expected, "managed CRC32")
	out := must(manager.GetObject(ctx, &transfermanager.GetObjectInput{Bucket: bucket, Key: key}))
	require(bytes.Equal(must(io.ReadAll(out.Body)), data), "managed download")
	head := must(client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: bucket, Key: key, PartNumber: aws.Int32(1)}))
	require(aws.ToInt32(head.PartsCount) == 5 && aws.ToInt64(head.ContentLength) == 8<<20, "managed part layout")
	tags := &types.Tagging{TagSet: []types.Tag{{Key: aws.String("team"), Value: aws.String("reports")}}}
	must(client.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{Bucket: bucket, Key: key, Tagging: tags}))
	query := &s3.GetObjectTaggingInput{Bucket: bucket, Key: key}
	got := must(client.GetObjectTagging(ctx, query)).TagSet
	require(len(got) == 1 && aws.ToString(got[0].Value) == "reports", "managed tag")
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::` + *bucket + `/*","Condition":{"StringEquals":{"s3:ExistingObjectTag/team":["reports","sealed"]},"Null":{"s3:ExistingObjectTag/team":"false"}}},{"Effect":"Deny","Principal":"*","Action":"s3:PutObjectTagging","Resource":"arn:aws:s3:::` + *bucket + `/*","Condition":{"StringNotEquals":{"s3:RequestObjectTag/team":["public","review"]}}}]}`
	must(client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{Bucket: bucket, Policy: aws.String(policy)}))
	probe := &s3.GetObjectInput{Bucket: bucket, Key: key, Range: aws.String("bytes=0-2")}
	_, err := client.GetObject(ctx, probe)
	var api smithy.APIError
	require(errors.As(err, &api) && api.ErrorCode() == "AccessDenied", "tag condition")
	_, err = client.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{Bucket: bucket, Key: key, Tagging: tags})
	require(errors.As(err, &api) && api.ErrorCode() == "AccessDenied", "request tag condition")
	tags.TagSet[0].Value = aws.String("review")
	must(client.PutObjectTagging(ctx, &s3.PutObjectTaggingInput{Bucket: bucket, Key: key, Tagging: tags}))
	require(aws.ToString(must(client.GetObjectTagging(ctx, query)).TagSet[0].Value) == "review", "permitted tag")
	must(client.DeleteObjectTagging(ctx, &s3.DeleteObjectTaggingInput{Bucket: bucket, Key: key}))
	after := must(client.GetObject(ctx, probe))
	require(bytes.Equal(must(io.ReadAll(after.Body)), data[:3]), "tag transition")
	after.Body.Close()
	must(client.DeleteBucketPolicy(ctx, &s3.DeleteBucketPolicyInput{Bucket: bucket}))
	require(len(must(client.GetObjectTagging(ctx, query)).TagSet) == 0, "managed tag delete")
	must(client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: bucket, Key: key}))
}

// Compare the actual file after parallel WriterAt calls. A byte counter alone
// cannot detect overlapping writes or holes caused by inferred part offsets.
func download(ctx context.Context, manager *transfermanager.Client, input *transfermanager.GetObjectInput, expected string, ranges, missing bool) {
	file := must(os.CreateTemp("", "cutie-download-*"))
	defer os.Remove(file.Name())
	defer file.Close()
	var opts []func(*transfermanager.Options)
	if ranges {
		opts = append(opts, func(o *transfermanager.Options) { o.GetObjectType = tmtypes.GetObjectRanges })
	}
	out, err := manager.DownloadObject(ctx, &transfermanager.DownloadObjectInput{
		Bucket: input.Bucket, Key: input.Key, VersionID: input.VersionID, WriterAt: file,
	}, opts...)
	if missing && !ranges {
		var response interface{ HTTPStatusCode() int }
		require(errors.As(err, &response) && response.HTTPStatusCode() == 501, "expected DownloadObject layout rejection")
		require(must(file.Stat()).Size() == 0, "legacy download wrote partial output")
		return
	}
	if err != nil {
		panic(err)
	}
	require(aws.ToString(out.VersionID) == aws.ToString(input.VersionID), "wrong file version")
	must(file.Seek(0, io.SeekStart))
	digest := sha256.New()
	size := must(io.Copy(digest, file))
	require(size == aws.ToInt64(out.ContentLength) && hex.EncodeToString(digest.Sum(nil)) == expected, "DownloadObject file mismatch")
}

// Historical uploads have no recoverable part boundaries. Explicitly pin the
// version and compare against a digest recorded independently before migration.
func historical(ctx context.Context, client *s3.Client, expected string, missing bool) {
	manager := transfermanager.New(client)
	input := &transfermanager.GetObjectInput{
		Bucket: aws.String("legacy"), Key: aws.String("private-stream"), VersionID: aws.String("null"),
	}
	download(ctx, manager, input, expected, false, missing)
	download(ctx, manager, input, expected, true, missing)
	if !missing {
		return
	}
	_, err := manager.GetObject(ctx, input)
	var response interface{ HTTPStatusCode() int }
	require(errors.As(err, &response) && response.HTTPStatusCode() == 501, "expected missing layout rejection")
	out := must(manager.GetObject(ctx, input, func(o *transfermanager.Options) {
		o.GetObjectType = tmtypes.GetObjectRanges
	}))
	digest := sha256.New()
	size := must(io.Copy(digest, out.Body))
	require(size == aws.ToInt64(out.ContentLength) && hex.EncodeToString(digest.Sum(nil)) == expected, "legacy range digest")
	require(aws.ToString(out.VersionID) == "null", "wrong legacy version")
}

func checkControls(ctx context.Context, client *s3.Client, bucket, key *string, size int) {
	data := &types.Tagging{TagSet: []types.Tag{{Key: aws.String("team"), Value: aws.String("storage")}}}
	must(client.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{Bucket: bucket, Tagging: data}))
	tags := must(client.GetBucketTagging(ctx, &s3.GetBucketTaggingInput{Bucket: bucket})).TagSet
	require(len(tags) == 1 && aws.ToString(tags[0].Value) == "storage", "bucket tags")
	must(client.PutBucketAbac(ctx, &s3.PutBucketAbacInput{Bucket: bucket, AbacStatus: &types.AbacStatus{Status: "Enabled"}}))
	require(must(client.GetBucketAbac(ctx, &s3.GetBucketAbacInput{Bucket: bucket})).AbacStatus.Status == "Enabled", "ABAC enabled")
	bucketRule := `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::` + *bucket + `/*","Condition":{"StringEquals":{"s3:BucketTag/team":"storage"},"Null":{"s3:if-match":"true"}}}]}`
	must(client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{Bucket: bucket, Policy: &bucketRule}))
	guarded := aws.String("abac-denied")
	guardedPut := must(client.PutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: guarded, IfNoneMatch: aws.String("*"), Body: bytes.NewReader([]byte("protected"))}))
	_, abacErr := client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: bucket, Key: aws.String("abac-denied")})
	var abacAPI smithy.APIError
	require(errors.As(abacErr, &abacAPI) && abacAPI.ErrorCode() == "AccessDenied", "bucket tag policy")
	must(client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: bucket, Key: guarded, IfMatch: guardedPut.ETag}))
	must(client.DeleteBucketPolicy(ctx, &s3.DeleteBucketPolicyInput{Bucket: bucket}))
	must(client.PutBucketAbac(ctx, &s3.PutBucketAbacInput{Bucket: bucket, AbacStatus: &types.AbacStatus{Status: "Disabled"}}))
	must(client.DeleteBucketTagging(ctx, &s3.DeleteBucketTaggingInput{Bucket: bucket}))
	block := &types.PublicAccessBlockConfiguration{BlockPublicAcls: aws.Bool(true), BlockPublicPolicy: aws.Bool(true), IgnorePublicAcls: aws.Bool(true), RestrictPublicBuckets: aws.Bool(true)}
	must(client.PutPublicAccessBlock(ctx, &s3.PutPublicAccessBlockInput{Bucket: bucket, PublicAccessBlockConfiguration: block}))
	config := must(client.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: bucket}))
	require(aws.ToBool(config.PublicAccessBlockConfiguration.RestrictPublicBuckets), "public access")
	must(client.DeletePublicAccessBlock(ctx, &s3.DeletePublicAccessBlockInput{Bucket: bucket}))
	own := &types.OwnershipControls{Rules: []types.OwnershipControlsRule{{ObjectOwnership: "BucketOwnerEnforced"}}}
	must(client.PutBucketOwnershipControls(ctx, &s3.PutBucketOwnershipControlsInput{Bucket: bucket, OwnershipControls: own}))
	controls := must(client.GetBucketOwnershipControls(ctx, &s3.GetBucketOwnershipControlsInput{Bucket: bucket})).OwnershipControls
	require(len(controls.Rules) == 1 && controls.Rules[0].ObjectOwnership == "BucketOwnerEnforced", "owner controls")
	must(client.DeleteBucketOwnershipControls(ctx, &s3.DeleteBucketOwnershipControlsInput{Bucket: bucket}))
	name := aws.String("review")
	note := []byte("approved")
	written := must(client.PutObjectAnnotation(ctx, &s3.PutObjectAnnotationInput{Bucket: bucket, Key: key, AnnotationName: name, AnnotationPayload: bytes.NewReader(note)}))
	read := must(client.GetObjectAnnotation(ctx, &s3.GetObjectAnnotationInput{Bucket: bucket, Key: key, AnnotationName: name}))
	body := must(io.ReadAll(read.AnnotationPayload))
	require(read.AnnotationPayload.Close() == nil && bytes.Equal(body, note) && aws.ToString(read.ETag) == aws.ToString(written.ETag), "annotation payload")
	listed := must(client.ListObjectAnnotations(ctx, &s3.ListObjectAnnotationsInput{Bucket: bucket, Key: key}))
	require(aws.ToInt32(listed.AnnotationCount) == 1 && len(listed.Annotations) == 1, "annotation count")
	must(client.DeleteObjectAnnotation(ctx, &s3.DeleteObjectAnnotationInput{Bucket: bucket, Key: key, AnnotationName: name}))
	attrs := must(client.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{Bucket: bucket, Key: key, ObjectAttributes: []types.ObjectAttributes{"ETag", "ObjectSize", "Checksum"}}))
	require(aws.ToInt64(attrs.ObjectSize) == int64(size) && attrs.Checksum.ChecksumCRC32 != nil && attrs.ETag != nil, "object attributes")
	owner := must(client.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: bucket})).Owner
	acl := must(client.GetObjectAcl(ctx, &s3.GetObjectAclInput{Bucket: bucket, Key: key}))
	require(aws.ToString(owner.ID) == aws.ToString(acl.Owner.ID) && len(acl.Grants) == 1, "private ACL")
}

func checkCors(ctx context.Context, client *s3.Client, bucket *string) {
	rule := types.CORSRule{
		AllowedOrigins: []string{"https://files.example.org"},
		AllowedMethods: []string{"GET", "PUT"},
		AllowedHeaders: []string{"content-type", "x-amz-*"},
		ExposeHeaders:  []string{"ETag"}, MaxAgeSeconds: aws.Int32(60),
	}
	must(client.PutBucketCors(ctx, &s3.PutBucketCorsInput{
		Bucket: bucket, CORSConfiguration: &types.CORSConfiguration{CORSRules: []types.CORSRule{rule}},
	}))
	config := must(client.GetBucketCors(ctx, &s3.GetBucketCorsInput{Bucket: bucket}))
	require(len(config.CORSRules) == 1, "CORS count")
	got := config.CORSRules[0]
	require(slices.Equal(got.AllowedOrigins, rule.AllowedOrigins) && slices.Equal(got.AllowedMethods, rule.AllowedMethods) &&
		slices.Equal(got.AllowedHeaders, rule.AllowedHeaders) && slices.Equal(got.ExposeHeaders, rule.ExposeHeaders) &&
		aws.ToInt32(got.MaxAgeSeconds) == 60, "CORS round trip")
	must(client.DeleteBucketCors(ctx, &s3.DeleteBucketCorsInput{Bucket: bucket}))
}

func verifyChecksumCopies(ctx context.Context, client *s3.Client, bucket, key *string) {
	dest := aws.String("checksum-copy")
	source := aws.String(*bucket + "/" + url.PathEscape(*key))
	copied := must(client.CopyObject(ctx, &s3.CopyObjectInput{Bucket: bucket, Key: dest, CopySource: source, ChecksumAlgorithm: types.ChecksumAlgorithmCrc32c}))
	require(aws.ToString(copied.CopyObjectResult.ChecksumCRC32C) == "4waSgw==", "copy checksum conversion")
	stage := must(client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: bucket, Key: dest, ChecksumAlgorithm: types.ChecksumAlgorithmCrc64nvme, ChecksumType: types.ChecksumTypeFullObject}))
	part := must(client.UploadPartCopy(ctx, &s3.UploadPartCopyInput{Bucket: bucket, Key: dest, UploadId: stage.UploadId, PartNumber: aws.Int32(1), CopySource: source}))
	require(aws.ToString(part.CopyPartResult.ChecksumCRC64NVME) == "rosUhgp5mIg=", "copied part")
	staged := must(client.GetPart(ctx, &s3.GetPartInput{Bucket: bucket, Key: dest, UploadId: stage.UploadId, PartNumber: aws.Int32(1), ChecksumMode: types.ChecksumModeEnabled}))
	stageBytes := must(io.ReadAll(staged.Body))
	staged.Body.Close()
	require(string(stageBytes) == "123456789" && aws.ToString(staged.ChecksumCRC64NVME) == "rosUhgp5mIg=" && string(staged.MultipartUploadStatus) == "IN_PROGRESS", "read staged copy")
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetIncompleteUpload","Resource":"arn:aws:s3:::` + *bucket + `/*"}]}`
	must(client.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{Bucket: bucket, Policy: aws.String(policy)}))
	stored := must(client.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{Bucket: bucket}))
	status := must(client.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{Bucket: bucket}))
	require(aws.ToString(stored.Policy) == policy && status.PolicyStatus != nil && status.PolicyStatus.IsPublic != nil && !*status.PolicyStatus.IsPublic, "stored private policy")
	checkError := func(code string) {
		_, err := client.GetPart(ctx, &s3.GetPartInput{Bucket: bucket, Key: dest, UploadId: stage.UploadId, PartNumber: aws.Int32(1)})
		var api smithy.APIError
		require(errors.As(err, &api) && api.ErrorCode() == code, "GetPart: expected "+code)
	}
	checkError("AccessDenied")
	must(client.DeleteBucketPolicy(ctx, &s3.DeleteBucketPolicyInput{Bucket: bucket}))
	_, missing := client.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{Bucket: bucket})
	var policyError smithy.APIError
	require(errors.As(missing, &policyError) && policyError.ErrorCode() == "NoSuchBucketPolicy", "deleted policy")
	listed := must(client.ListParts(ctx, &s3.ListPartsInput{Bucket: bucket, Key: dest, UploadId: stage.UploadId}))
	require(len(listed.Parts) == 1 && aws.ToString(listed.Parts[0].ChecksumCRC64NVME) == "rosUhgp5mIg=", "list checksums")
	query := &s3.ListMultipartUploadsInput{Bucket: bucket, Prefix: dest}
	pending := must(client.ListMultipartUploads(ctx, query)).Uploads
	require(aws.ToString(listed.Owner.ID) != "" && *listed.Owner.ID == *pending[0].Owner.ID, "multipart canonical owner")
	grouped := must(client.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{Bucket: bucket, Prefix: dest, Delimiter: aws.String("/")}))
	require(len(grouped.Uploads) == 1 && len(grouped.CommonPrefixes) == 0, "exact prefix with delimiter")
	require(len(pending) == 1 && aws.ToString(pending[0].Key) == *dest && aws.ToString(pending[0].UploadId) == *stage.UploadId, "pending copy")
	must(client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: bucket, Key: dest, UploadId: stage.UploadId}))
	require(len(must(client.ListMultipartUploads(ctx, query)).Uploads) == 0, "aborted upload still listed")
	checkError("NoSuchUpload")
	kept := must(client.GetObject(ctx, &s3.GetObjectInput{Bucket: bucket, Key: dest, ChecksumMode: types.ChecksumModeEnabled}))
	defer kept.Body.Close()
	require(string(must(io.ReadAll(kept.Body))) == "123456789" && aws.ToString(kept.ChecksumCRC32C) == "4waSgw==", "aborted copy preserved object")
	done := must(client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: bucket, Key: dest}))
	extra := must(client.UploadPartCopy(ctx, &s3.UploadPartCopyInput{Bucket: bucket, Key: dest, UploadId: done.UploadId, PartNumber: aws.Int32(1), CopySource: source}))
	parts := []types.CompletedPart{{PartNumber: aws.Int32(1), ETag: extra.CopyPartResult.ETag}}
	must(client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{Bucket: bucket, Key: dest, UploadId: done.UploadId, MultipartUpload: &types.CompletedMultipartUpload{Parts: parts}}))
	completed := must(client.GetPart(ctx, &s3.GetPartInput{Bucket: bucket, Key: dest, UploadId: done.UploadId, PartNumber: aws.Int32(1), Range: aws.String("bytes=1-3")}))
	chunk := must(io.ReadAll(completed.Body))
	completed.Body.Close()
	require(string(chunk) == "234" && aws.ToString(completed.ContentRange) == "bytes 1-3/9" && string(completed.MultipartUploadStatus) == "COMPLETED", "completed range")
	must(client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: bucket, Key: dest}))
}

func bucketSettings(ctx context.Context, client *s3.Client, bucket *string) {
	must(client.PutBucketAccelerateConfiguration(ctx, &s3.PutBucketAccelerateConfigurationInput{
		Bucket: bucket, AccelerateConfiguration: &types.AccelerateConfiguration{Status: "Suspended"}}))
	acceleration := must(client.GetBucketAccelerateConfiguration(ctx, &s3.GetBucketAccelerateConfigurationInput{Bucket: bucket}))
	require(acceleration.Status == "Suspended", "suspended acceleration")
	must(client.PutBucketRequestPayment(ctx, &s3.PutBucketRequestPaymentInput{
		Bucket: bucket, RequestPaymentConfiguration: &types.RequestPaymentConfiguration{Payer: "BucketOwner"}}))
	payment := must(client.GetBucketRequestPayment(ctx, &s3.GetBucketRequestPaymentInput{Bucket: bucket}))
	require(payment.Payer == "BucketOwner", "owner payment")
	must(client.PutBucketDefaultStorageClass(ctx, &s3.PutBucketDefaultStorageClassInput{
		Bucket: bucket, DefaultStorageClassConfiguration: &types.DefaultStorageClassConfiguration{DefaultStorageClass: "STANDARD"}}))
	storage := must(client.GetBucketDefaultStorageClass(ctx, &s3.GetBucketDefaultStorageClassInput{Bucket: bucket}))
	require(storage.DefaultStorageClassConfiguration.DefaultStorageClass == "STANDARD", "default storage class")

	index := &types.IndexDocument{Suffix: aws.String("index.html")}
	must(client.PutBucketWebsite(ctx, &s3.PutBucketWebsiteInput{
		Bucket: bucket, WebsiteConfiguration: &types.WebsiteConfiguration{IndexDocument: index}}))
	website := &s3.GetBucketWebsiteInput{Bucket: bucket}
	require(aws.ToString(must(client.GetBucketWebsite(ctx, website)).IndexDocument.Suffix) == "index.html", "website index")
	must(client.DeleteBucketWebsite(ctx, &s3.DeleteBucketWebsiteInput{Bucket: bucket}))
	_, missing := client.GetBucketWebsite(ctx, website)
	var problem smithy.APIError
	require(errors.As(missing, &problem) && problem.ErrorCode() == "NoSuchWebsiteConfiguration", "website delete")

	id := aws.String("check")
	rule := types.AnalyticsConfiguration{Id: id, Filter: &types.AnalyticsFilterMemberPrefix{Value: "private/"},
		StorageClassAnalysis: &types.StorageClassAnalysis{}}
	must(client.PutBucketAnalyticsConfiguration(ctx, &s3.PutBucketAnalyticsConfigurationInput{
		Bucket: bucket, Id: id, AnalyticsConfiguration: &rule}))
	query := &s3.GetBucketAnalyticsConfigurationInput{Bucket: bucket, Id: id}
	saved := must(client.GetBucketAnalyticsConfiguration(ctx, query)).AnalyticsConfiguration
	require(saved.StorageClassAnalysis != nil && saved.Filter.(*types.AnalyticsFilterMemberPrefix).Value == "private/", "analytics filter")
	page := must(client.ListBucketAnalyticsConfigurations(ctx, &s3.ListBucketAnalyticsConfigurationsInput{Bucket: bucket}))
	require(len(page.AnalyticsConfigurationList) == 1 && *page.AnalyticsConfigurationList[0].Id == *id, "analytics list")
	must(client.DeleteBucketAnalyticsConfiguration(ctx, &s3.DeleteBucketAnalyticsConfigurationInput{Bucket: bucket, Id: id}))
	_, missing = client.GetBucketAnalyticsConfiguration(ctx, query)
	require(errors.As(missing, &problem) && problem.ErrorCode() == "NoSuchConfiguration", "analytics delete")
}

func legacyLifecycle(ctx context.Context, adapter *s3.Client, bucket *string) {
	rule := types.LifecycleRule{ID: aws.String("old"), Status: "Disabled", Prefix: aws.String("old/"),
		AbortIncompleteMultipartUpload: &types.AbortIncompleteMultipartUpload{DaysAfterInitiation: aws.Int32(7)}}
	must(adapter.PutBucketLifecycleConfiguration(ctx, &s3.PutBucketLifecycleConfigurationInput{
		Bucket: bucket, LifecycleConfiguration: &types.BucketLifecycleConfiguration{Rules: []types.LifecycleRule{rule}}}))
	saved := must(adapter.GetBucketLifecycleConfiguration(ctx, &s3.GetBucketLifecycleConfigurationInput{Bucket: bucket})).Rules
	require(len(saved) == 1 && saved[0].Filter == nil && *saved[0].Prefix == *rule.Prefix && *saved[0].ID == *rule.ID &&
		saved[0].Status == rule.Status && *saved[0].AbortIncompleteMultipartUpload.DaysAfterInitiation == 7, "legacy lifecycle")
}

func legacyNotification(ctx context.Context, adapter *s3.Client, bucket *string) {
	type legacyQueue struct {
		ID, Queue string
		Event     types.Event
	}
	queue := legacyQueue{"v1", "arn:cutie:sqs:local:000000000000:reports", "s3:ObjectCreated:Put"}
	rule := types.QueueConfiguration{Id: &queue.ID, QueueArn: &queue.Queue, Events: []types.Event{queue.Event}}
	must(adapter.PutBucketNotificationConfiguration(ctx, &s3.PutBucketNotificationConfigurationInput{
		Bucket: bucket, NotificationConfiguration: &types.NotificationConfiguration{QueueConfigurations: []types.QueueConfiguration{rule}}}))
	saved := must(adapter.GetBucketNotificationConfiguration(ctx, &s3.GetBucketNotificationConfigurationInput{Bucket: bucket}))
	require(len(saved.QueueConfigurations) == 1, "legacy queue count")
	q := saved.QueueConfigurations[0]
	require(len(q.Events) == 1 && (legacyQueue{*q.Id, *q.QueueArn, q.Events[0]}) == queue, "legacy queue")
}

func metadata(ctx context.Context, client *s3.Client, bucket *string) {
	journal := &types.JournalTableConfiguration{RecordExpiration: &types.RecordExpiration{Expiration: "DISABLED"}}
	must(client.CreateBucketMetadataConfiguration(ctx, &s3.CreateBucketMetadataConfigurationInput{
		Bucket: bucket, MetadataConfiguration: &types.MetadataConfiguration{JournalTableConfiguration: journal}}))
	expiration := &types.RecordExpiration{Expiration: "ENABLED", Days: aws.Int32(30)}
	must(client.UpdateBucketMetadataJournalTableConfiguration(ctx, &s3.UpdateBucketMetadataJournalTableConfigurationInput{
		Bucket: bucket, JournalTableConfiguration: &types.JournalTableConfigurationUpdates{RecordExpiration: expiration}}))
	must(client.UpdateBucketMetadataInventoryTableConfiguration(ctx, &s3.UpdateBucketMetadataInventoryTableConfigurationInput{
		Bucket: bucket, InventoryTableConfiguration: &types.InventoryTableConfigurationUpdates{ConfigurationState: "ENABLED"}}))
	must(client.UpdateBucketMetadataAnnotationTableConfiguration(ctx, &s3.UpdateBucketMetadataAnnotationTableConfigurationInput{
		Bucket: bucket, AnnotationTableConfiguration: &types.AnnotationTableConfigurationUpdates{ConfigurationState: "ENABLED"}}))
	config := must(client.GetBucketMetadataConfiguration(ctx, &s3.GetBucketMetadataConfigurationInput{Bucket: bucket}))
	result := config.GetBucketMetadataConfigurationResult.MetadataConfigurationResult
	saved := result.JournalTableConfigurationResult
	require(aws.ToString(saved.TableStatus) == "ACTIVE" && saved.RecordExpiration.Expiration == "ENABLED" &&
		aws.ToInt32(saved.RecordExpiration.Days) == 30, "metadata journal")
	require(result.InventoryTableConfigurationResult.ConfigurationState == "ENABLED" &&
		result.AnnotationTableConfigurationResult.ConfigurationState == "ENABLED", "metadata tables")
	must(client.DeleteBucketMetadataConfiguration(ctx, &s3.DeleteBucketMetadataConfigurationInput{Bucket: bucket}))
	dest := &types.S3TablesDestination{
		TableBucketArn: aws.String("arn:aws:s3tables:us-east-1:000000000000:bucket/local"),
		TableName:      aws.String("mytable"),
	}
	must(client.CreateBucketMetadataTableConfiguration(ctx, &s3.CreateBucketMetadataTableConfigurationInput{
		Bucket: bucket, MetadataTableConfiguration: &types.MetadataTableConfiguration{S3TablesDestination: dest}}))
	get := &s3.GetBucketMetadataTableConfigurationInput{Bucket: bucket}
	table := must(client.GetBucketMetadataTableConfiguration(ctx, get)).GetBucketMetadataTableConfigurationResult
	name := table.MetadataTableConfigurationResult.S3TablesDestinationResult.TableName
	require(aws.ToString(table.Status) == "ACTIVE" && aws.ToString(name) == "mytable", "metadata table destination")
	must(client.DeleteBucketMetadataTableConfiguration(ctx, &s3.DeleteBucketMetadataTableConfigurationInput{Bucket: bucket}))
}

func tiering(ctx context.Context, client *s3.Client, bucket *string) {
	id := aws.String("report")
	plan := &types.IntelligentTieringConfiguration{Id: id, Status: "Enabled",
		Tierings: []types.Tiering{{Days: aws.Int32(90), AccessTier: "ARCHIVE_ACCESS"}}}
	must(client.PutBucketIntelligentTieringConfiguration(ctx, &s3.PutBucketIntelligentTieringConfigurationInput{
		Bucket: bucket, Id: id, IntelligentTieringConfiguration: plan}))
	query := &s3.GetBucketIntelligentTieringConfigurationInput{Bucket: bucket, Id: id}
	saved := must(client.GetBucketIntelligentTieringConfiguration(ctx, query)).IntelligentTieringConfiguration
	require(saved.Status == "Enabled" && len(saved.Tierings) == 1 &&
		saved.Tierings[0].AccessTier == "ARCHIVE_ACCESS" && aws.ToInt32(saved.Tierings[0].Days) == 90, "tiering plan")
	page := must(client.ListBucketIntelligentTieringConfigurations(ctx, &s3.ListBucketIntelligentTieringConfigurationsInput{Bucket: bucket}))
	require(len(page.IntelligentTieringConfigurationList) == 1 && *page.IntelligentTieringConfigurationList[0].Id == *id, "tiering list")
	must(client.DeleteBucketIntelligentTieringConfiguration(ctx, &s3.DeleteBucketIntelligentTieringConfigurationInput{Bucket: bucket, Id: id}))
	_, missing := client.GetBucketIntelligentTieringConfiguration(ctx, query)
	var problem smithy.APIError
	require(errors.As(missing, &problem) && problem.ErrorCode() == "NoSuchConfiguration", "tiering delete")
}

func directory(ctx context.Context, client *s3.Client) {
	bucket := aws.String("directory-sdk")
	config := &types.CreateBucketConfiguration{
		Bucket:   &types.BucketInfo{Type: "Directory", DataRedundancy: "SingleAvailabilityZone"},
		Location: &types.LocationInfo{Type: "AvailabilityZone", Name: aws.String("local-1")}}
	must(client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: bucket, CreateBucketConfiguration: config}))
	page := must(client.ListDirectoryBuckets(ctx, &s3.ListDirectoryBucketsInput{MaxDirectoryBuckets: aws.Int32(50)}))
	require(len(page.Buckets) == 1 && *page.Buckets[0].Name == *bucket, "directory listing")
	must(client.PutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: aws.String("source"), Body: bytes.NewReader([]byte("directory"))}))
	key := aws.String("renamed")
	must(client.RenameObject(ctx, &s3.RenameObjectInput{Bucket: bucket, Key: key,
		RenameSource: aws.String("source"), DestinationIfNoneMatch: aws.String("*")}))
	session := must(client.CreateSession(ctx, &s3.CreateSessionInput{Bucket: bucket, SessionMode: "ReadOnly"})).Credentials
	require(aws.ToString(session.SessionToken) != "" && session.Expiration.After(time.Now()), "directory credentials")
	opts := client.Options()
	opts.Credentials = credentials.NewStaticCredentialsProvider(*session.AccessKeyId, *session.SecretAccessKey, *session.SessionToken)
	reader := s3.New(opts)
	data := read(must(reader.GetObject(ctx, &s3.GetObjectInput{Bucket: bucket, Key: key})))
	require(string(data) == "directory", "directory session read")
}

func restoreArchive(ctx context.Context, client *s3.Client) {
	bucket, key := aws.String("restore-sdk"), aws.String("doc")
	head := must(client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: bucket, Key: key}))
	require(head.ArchiveStatus == "ARCHIVE_ACCESS", "cold archive")
	must(client.RestoreObject(ctx, &s3.RestoreObjectInput{Bucket: bucket, Key: key, RestoreRequest: &types.RestoreRequest{}}))
	body := must(client.GetObject(ctx, &s3.GetObjectInput{Bucket: bucket, Key: key})).Body
	defer body.Close()
	require(bytes.Equal(must(io.ReadAll(body)), bytes.Repeat([]byte("T"), 131072)), "archive restored")
}

func objectReads(ctx context.Context, client *s3.Client, bucket *string) {
	key := aws.String("select.csv")
	body := []byte("one,1\ntwo,2\n")
	must(client.PutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: key, Body: bytes.NewReader(body)}))
	ownership := func(mode types.ObjectOwnership) {
		controls := &types.OwnershipControls{Rules: []types.OwnershipControlsRule{{ObjectOwnership: mode}}}
		must(client.PutBucketOwnershipControls(ctx, &s3.PutBucketOwnershipControlsInput{Bucket: bucket, OwnershipControls: controls}))
	}
	ownership("BucketOwnerPreferred")
	must(client.PutBucketAcl(ctx, &s3.PutBucketAclInput{Bucket: bucket, ACL: "private"}))
	must(client.PutObjectAcl(ctx, &s3.PutObjectAclInput{Bucket: bucket, Key: key, ACL: "private"}))
	acl := must(client.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: bucket}))
	obj := must(client.GetObjectAcl(ctx, &s3.GetObjectAclInput{Bucket: bucket, Key: key}))
	for _, grants := range [][]types.Grant{acl.Grants, obj.Grants} {
		require(len(grants) == 1 && *grants[0].Grantee.ID == *acl.Owner.ID && grants[0].Permission == "FULL_CONTROL", "owner-only grants")
	}
	ownership("BucketOwnerEnforced")
	torrent := must(client.GetObjectTorrent(ctx, &s3.GetObjectTorrentInput{Bucket: bucket, Key: key})).Body
	defer torrent.Close()
	raw := must(io.ReadAll(torrent))
	require(bytes.Contains(raw, []byte("6:pieces")) && bytes.Contains(raw, []byte("7:privatei1e")), "private torrent")
	stream := must(client.SelectObjectContent(ctx, &s3.SelectObjectContentInput{Bucket: bucket, Key: key,
		Expression: aws.String("SELECT * FROM S3Object"), ExpressionType: "SQL",
		InputSerialization:  &types.InputSerialization{CSV: &types.CSVInput{}},
		OutputSerialization: &types.OutputSerialization{CSV: &types.CSVOutput{}}})).GetStream()
	defer stream.Close()
	var rows bytes.Buffer
	ended := false
	for event := range stream.Events() {
		require(!ended, "select event after end")
		switch e := event.(type) {
		case *types.SelectObjectContentEventStreamMemberRecords:
			rows.Write(e.Value.Payload)
		case *types.SelectObjectContentEventStreamMemberEnd:
			ended = true
		}
	}
	if err := stream.Err(); err != nil {
		panic(err)
	}
	require(ended && bytes.Equal(rows.Bytes(), body), "select rows")

	arn := "arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111"
	kms := &types.ObjectEncryptionMemberSSEKMS{Value: types.SSEKMSEncryption{KMSKeyArn: aws.String(arn)}}
	must(client.UpdateObjectEncryption(ctx, &s3.UpdateObjectEncryptionInput{Bucket: bucket, Key: key, ObjectEncryption: kms}))
	head := must(client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: bucket, Key: key}))
	require(head.ServerSideEncryption == "aws:kms" && aws.ToString(head.SSEKMSKeyId) == arn, "KMS HEAD")
	encrypted := must(client.GetObject(ctx, &s3.GetObjectInput{Bucket: bucket, Key: key}))
	require(encrypted.ServerSideEncryption == "aws:kms" && aws.ToString(encrypted.SSEKMSKeyId) == arn, "KMS GET")
	require(bytes.Equal(read(encrypted), body), "KMS payload")
}

func inventory(ctx context.Context, client *s3.Client, bucket *string) {
	dest, id := aws.String("reports"), aws.String("check")
	rule := types.MetricsConfiguration{Id: id, Filter: &types.MetricsFilterMemberPrefix{Value: "private/"}}
	must(client.PutBucketMetricsConfiguration(ctx, &s3.PutBucketMetricsConfigurationInput{Bucket: bucket, Id: id, MetricsConfiguration: &rule}))
	query := &s3.GetBucketMetricsConfigurationInput{Bucket: bucket, Id: id}
	result := must(client.GetBucketMetricsConfiguration(ctx, query)).MetricsConfiguration
	require(result.Filter.(*types.MetricsFilterMemberPrefix).Value == "private/", "metrics prefix")
	filters := must(client.ListBucketMetricsConfigurations(ctx, &s3.ListBucketMetricsConfigurationsInput{Bucket: bucket})).MetricsConfigurationList
	require(len(filters) == 1 && *filters[0].Id == *id, "metrics list")
	must(client.DeleteBucketMetricsConfiguration(ctx, &s3.DeleteBucketMetricsConfigurationInput{Bucket: bucket, Id: id}))
	_, missing := client.GetBucketMetricsConfiguration(ctx, query)
	var problem smithy.APIError
	require(errors.As(missing, &problem) && problem.ErrorCode() == "NoSuchConfiguration", "metrics delete")
	must(client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: dest}))
	plan := types.InventoryConfiguration{Id: id, IsEnabled: aws.Bool(true), IncludedObjectVersions: "Current",
		Destination: &types.InventoryDestination{S3BucketDestination: &types.InventoryS3BucketDestination{Bucket: aws.String("arn:aws:s3:::reports"), Format: "CSV"}},
		Schedule:    &types.InventorySchedule{Frequency: "Weekly"}, OptionalFields: []types.InventoryOptionalField{"Size"}}
	must(client.PutBucketInventoryConfiguration(ctx, &s3.PutBucketInventoryConfigurationInput{Bucket: bucket, Id: id, InventoryConfiguration: &plan}))
	get := &s3.GetBucketInventoryConfigurationInput{Bucket: bucket, Id: id}
	saved := must(client.GetBucketInventoryConfiguration(ctx, get)).InventoryConfiguration
	require(saved.Schedule.Frequency == "Weekly" && aws.ToBool(saved.IsEnabled), "inventory plan")
	page := must(client.ListBucketInventoryConfigurations(ctx, &s3.ListBucketInventoryConfigurationsInput{Bucket: bucket}))
	require(len(page.InventoryConfigurationList) == 1 && *page.InventoryConfigurationList[0].Id == *id, "inventory list")
	var report *string
	for n := 0; n < 40; n++ {
		page := must(client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: dest, Prefix: aws.String("go-hybrid/check/data/")}))
		if len(page.Contents) == 1 {
			report = page.Contents[0].Key
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	require(report != nil, "inventory delivery")
	body := must(client.GetObject(ctx, &s3.GetObjectInput{Bucket: dest, Key: report})).Body
	defer body.Close()
	gz := must(gzip.NewReader(body))
	defer gz.Close()
	require(string(must(io.ReadAll(gz))) == `"go-hybrid","archive%20%2B%201.bin","9"`+"\n", "inventory data")
	must(client.DeleteBucketInventoryConfiguration(ctx, &s3.DeleteBucketInventoryConfigurationInput{Bucket: bucket, Id: id}))
	_, err := client.GetBucketInventoryConfiguration(ctx, get)
	var api smithy.APIError
	require(errors.As(err, &api) && api.ErrorCode() == "NoSuchConfiguration", "inventory delete")
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	roots := x509.NewCertPool()
	require(roots.AppendCertsFromPEM(must(os.ReadFile(os.Args[2]))), "missing test CA")
	secret := string(must(io.ReadAll(os.Stdin)))
	virtual := len(os.Args) == 4 && os.Args[3] == "virtual"
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
	if len(os.Args) == 4 && os.Args[3] == "scope" {
		checkScope(ctx, transport, secret)
		return
	}
	if len(os.Args) == 6 && os.Args[3] == "profile" {
		profileTest(ctx, transport, os.Args[1], os.Args[4], os.Args[5])
		return
	}
	var resolved atomic.Bool
	if virtual {
		transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			require(err == nil && (host == "go-hybrid.s3.cutie.test" || host == "reports.s3.cutie.test" || host == "restore-sdk.s3.cutie.test" || host == "legacy-sdk.s3.cutie.test"), "unexpected test host")
			if host == "go-hybrid.s3.cutie.test" {
				resolved.Store(true)
			}
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
		}
	}
	cfg := must(config.LoadDefaultConfig(ctx, config.WithRegion("us-east-1"),
		config.WithHTTPClient(&http.Client{Transport: transport}),
		config.WithCredentialsProvider(aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "test", SecretAccessKey: secret}, nil
		}))))
	if len(os.Args) == 4 && (os.Args[3] == "GetSessionToken" || os.Args[3] == "AssumeRole") {
		sessionTest(ctx, cfg, os.Args[1], secret, os.Args[3])
		return
	}
	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(os.Args[1])
		o.UsePathStyle = !virtual
		// Bucketless ListDirectoryBuckets must use the caller credentials.
		o.DisableS3ExpressSessionAuth = aws.Bool(true)
	})
	if virtual {
		bucket, key := aws.String("go-hybrid"), aws.String("archive + 1.bin")
		must(client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: bucket}))
		must(client.PutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: key, Body: bytes.NewReader([]byte("123456789"))}))
		verifyChecksumCopies(ctx, client, bucket, key)
		bucketSettings(ctx, client, bucket)
		inventory(ctx, client, bucket)
		legacy := aws.String("legacy-sdk")
		must(client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: legacy}))
		legacyLifecycle(ctx, client, legacy)
		legacyNotification(ctx, client, legacy)
		metadata(ctx, client, bucket)
		tiering(ctx, client, bucket)
		objectReads(ctx, client, bucket)
		restoreArchive(ctx, client)
		require(resolved.Load(), "expected virtual-host routing")
		return
	}
	if len(os.Args) == 4 && os.Args[3] == "overwrite" {
		checkOverwrite(ctx, client)
		return
	}
	if len(os.Args) == 5 {
		historical(ctx, client, os.Args[3], os.Args[4] == "legacy")
		return
	}
	bucket, key := aws.String("go-hybrid"), aws.String("archive + 1.bin")
	sizeMiB := 32
	if len(os.Args) == 4 && os.Args[3] == "streamed" {
		sizeMiB = 33
	}
	data := make([]byte, sizeMiB<<20)
	must(rand.Read(data))
	must(client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: bucket}))
	checkRetention(ctx, client)
	logs := aws.String("go-logs")
	must(client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: logs}))
	logging := &types.BucketLoggingStatus{LoggingEnabled: &types.LoggingEnabled{TargetBucket: logs, TargetPrefix: aws.String("s3/")}}
	must(client.PutBucketLogging(ctx, &s3.PutBucketLoggingInput{Bucket: bucket, BucketLoggingStatus: logging}))
	route := must(client.GetBucketLogging(ctx, &s3.GetBucketLoggingInput{Bucket: bucket}))
	require(aws.ToString(route.LoggingEnabled.TargetBucket) == *logs, "log target")
	for i := 0; ; i++ {
		entries := must(client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: logs, Prefix: aws.String("s3/")}))
		if len(entries.Contents) > 0 {
			break
		}
		require(i < 50, "access log delivery")
		time.Sleep(40 * time.Millisecond)
	}
	must(client.PutBucketLogging(ctx, &s3.PutBucketLoggingInput{Bucket: bucket, BucketLoggingStatus: &types.BucketLoggingStatus{}}))
	queue := "arn:cutie:sqs:local:000000000000:" + *logs
	notify := &types.NotificationConfiguration{QueueConfigurations: []types.QueueConfiguration{{Id: aws.String("go"), QueueArn: &queue, Events: []types.Event{"s3:ObjectCreated:Put"}}}}
	must(client.PutBucketNotificationConfiguration(ctx, &s3.PutBucketNotificationConfigurationInput{Bucket: bucket, NotificationConfiguration: notify}))
	notificationConfig := must(client.GetBucketNotificationConfiguration(ctx, &s3.GetBucketNotificationConfigurationInput{Bucket: bucket}))
	require(aws.ToString(notificationConfig.QueueConfigurations[0].QueueArn) == queue, "local queue")
	must(client.PutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: aws.String("notice"), Body: bytes.NewReader([]byte("created"))}))
	entries := must(client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: logs, Prefix: aws.String("events/")}))
	require(len(entries.Contents) == 2, "queue delivery")
	must(client.PutBucketNotificationConfiguration(ctx, &s3.PutBucketNotificationConfigurationInput{Bucket: bucket, NotificationConfiguration: &types.NotificationConfiguration{}}))
	must(client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: bucket, Key: aws.String("notice")}))
	checkCors(ctx, client, bucket)
	nvme := must(client.PutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: key, Body: bytes.NewReader([]byte("123456789")), ChecksumCRC64NVME: aws.String("rosUhgp5mIg=")}))
	require(aws.ToString(nvme.ChecksumCRC64NVME) == "rosUhgp5mIg=", "NVME PUT")
	checked := must(client.GetObject(ctx, &s3.GetObjectInput{Bucket: bucket, Key: key, ChecksumMode: types.ChecksumModeEnabled}))
	nvmeData := must(io.ReadAll(checked.Body))
	checked.Body.Close()
	require(string(nvmeData) == "123456789" && aws.ToString(checked.ChecksumCRC64NVME) == "rosUhgp5mIg=", "NVME GET")
	verifyChecksumCopies(ctx, client, bucket, key)
	expires := time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)
	put := must(client.PutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: key, ACL: types.ObjectCannedACLBucketOwnerFullControl,
		ContentEncoding: aws.String("identity"), ContentLanguage: aws.String("ko-KR"), Expires: &expires, Body: bytes.NewReader(data)}))
	expected := base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint32(nil, crc32.ChecksumIEEE(data)))
	checkControls(ctx, client, bucket, key, len(data))
	require(aws.ToString(put.ChecksumCRC32) == expected, "default CRC32")
	_, err := client.PutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: key,
		Body: bytes.NewReader([]byte("reject")), ChecksumCRC32: aws.String("AAAAAA=="),
	})
	var api smithy.APIError
	require(errors.As(err, &api) && api.ErrorCode() == "BadDigest", "expected BadDigest")
	get := must(client.GetObject(ctx, &s3.GetObjectInput{Bucket: bucket, Key: key, ChecksumMode: types.ChecksumModeEnabled}))
	require(aws.ToString(get.ChecksumCRC32) == expected && bytes.Equal(read(get), data), "original data after rejected overwrite")
	upload := must(client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: bucket, Key: key, ACL: types.ObjectCannedACLBucketOwnerFullControl,
		ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
	}))
	parts := []types.CompletedPart{}
	composite := sha256.New()
	tail := []byte("end")
	for i, block := range [][]byte{data, tail} {
		n := aws.Int32(int32(i + 1))
		part := must(client.UploadPart(ctx, &s3.UploadPartInput{Bucket: bucket, Key: key, UploadId: upload.UploadId,
			PartNumber: n, Body: bytes.NewReader(block), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
		}))
		digest := sha256.Sum256(block)
		composite.Write(digest[:])
		require(aws.ToString(part.ChecksumSHA256) == base64.StdEncoding.EncodeToString(digest[:]), "part digest")
		parts = append(parts, types.CompletedPart{PartNumber: n, ETag: part.ETag, ChecksumSHA256: part.ChecksumSHA256})
	}
	complete := &s3.CompleteMultipartUploadInput{
		Bucket: bucket, Key: key, UploadId: upload.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: parts}, IfMatch: aws.String(`"stale"`),
	}
	_, err = client.CompleteMultipartUpload(ctx, complete)
	require(errors.As(err, &api) && api.ErrorCode() == "PreconditionFailed", "expected stale ETag rejection")
	preview := must(client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: bucket, Key: key,
		ResponseCacheControl: aws.String("no-store"), ResponseContentDisposition: aws.String("attachment")}))
	require(aws.ToString(preview.CacheControl) == "no-store" && aws.ToString(preview.ContentDisposition) == "attachment", "HEAD overrides")
	original := must(client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: bucket, Key: key}))
	require(aws.ToString(original.ContentEncoding) == "identity" && aws.ToString(original.ContentLanguage) == "ko-KR" &&
		aws.ToTime(original.Expires).Equal(expires), "stored representation headers")
	require(original.CacheControl == nil && original.ContentDisposition == nil, "persisted overrides")
	require(aws.ToString(original.ETag) == aws.ToString(put.ETag), "old object replaced")
	listed := must(client.ListParts(ctx, &s3.ListPartsInput{Bucket: bucket, Key: key, UploadId: upload.UploadId}))
	require(len(listed.Parts) == 2, "part inventory after rejected completion")
	complete.IfMatch = put.ETag
	must(client.CompleteMultipartUpload(ctx, complete))

	// The SDK skips composite checksum validation. Compare both the digest and the payload.
	full := must(client.GetObject(ctx, &s3.GetObjectInput{Bucket: bucket, Key: key, ChecksumMode: types.ChecksumModeEnabled}))
	require(aws.ToString(full.ChecksumSHA256) == base64.StdEncoding.EncodeToString(composite.Sum(nil))+"-2", "composite digest")
	require(bytes.Equal(read(full), append(data, tail...)), "multipart body")
	partial := must(client.GetObject(ctx, &s3.GetObjectInput{Bucket: bucket, Key: key, Range: aws.String("bytes=-3")}))
	require(bytes.Equal(read(partial), tail), "range body")
	size := len(data) + len(tail)
	_, rangeErr := client.GetObject(ctx, &s3.GetObjectInput{Bucket: bucket, Key: key, Range: aws.String(fmt.Sprintf("bytes=%d-", size))})
	var response *smithyhttp.ResponseError
	require(errors.As(rangeErr, &response) && response.HTTPStatusCode() == 416 &&
		response.HTTPResponse().Header.Get("Content-Range") == fmt.Sprintf("bytes */%d", size), "range error length")
	must(client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: bucket, Key: key}))
	managed(ctx, client, bucket, append(data, tail...))
	must(client.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: bucket}))
	checkBatch(ctx, client)
	directory(ctx, client)
}
