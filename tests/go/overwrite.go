package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"sync/atomic"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/s3/transfermanager"
	tmtypes "github.com/aws/aws-sdk-go-v2/feature/s3/transfermanager/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// The transfer manager fetches chunk one before scheduling the rest. Replace
// the object just before the second request, without changing either request.
type overwriteClient struct {
	*s3.Client
	calls   atomic.Int32
	replace func(*s3.GetObjectInput)
}

func (c *overwriteClient) GetObject(ctx context.Context, in *s3.GetObjectInput, opts ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	if c.calls.Add(1) == 2 {
		c.replace(in)
	}
	return c.Client.GetObject(ctx, in, opts...)
}

func overwrite(ctx context.Context, client *s3.Client, ranges, pinned bool) {
	bucket, key := aws.String("overwrite-test"), aws.String("archive")
	uploader := transfermanager.New(client, func(o *transfermanager.Options) { o.MultipartUploadThreshold = 8 << 20 })
	upload := func(body []byte) {
		must(uploader.UploadObject(ctx, &transfermanager.UploadObjectInput{
			Bucket: bucket, Key: key, Body: bytes.NewReader(body),
		}))
	}
	original := bytes.Repeat([]byte{0x41}, (8<<20)+4096)
	replacement := bytes.Repeat([]byte{0x42}, len(original))
	upload(original)
	head := must(client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: bucket, Key: key}))
	require(aws.ToString(head.VersionId) != "" && aws.ToString(head.ETag) != "", "missing identity")
	hook := &overwriteClient{Client: client, replace: func(in *s3.GetObjectInput) {
		if pinned {
			require(aws.ToString(in.VersionId) == *head.VersionId, "lost version")
		} else {
			require(in.VersionId == nil && aws.ToString(in.IfMatch) == *head.ETag, "lost If-Match")
		}
		upload(replacement)
	}}
	file := must(os.CreateTemp("", "cutie-overwrite-*"))
	defer os.Remove(file.Name())
	defer file.Close()
	in := &transfermanager.DownloadObjectInput{Bucket: bucket, Key: key, WriterAt: file}
	if pinned {
		in.VersionID = head.VersionId
	}
	manager := transfermanager.New(hook, func(o *transfermanager.Options) {
		if ranges {
			o.GetObjectType = tmtypes.GetObjectRanges
		}
	})
	out, err := manager.DownloadObject(ctx, in)
	require(hook.calls.Load() == 2, "unexpected chunk count")
	must(file.Seek(0, io.SeekStart))
	got := must(io.ReadAll(file))
	if pinned {
		require(err == nil && aws.ToString(out.VersionID) == *head.VersionId && bytes.Equal(got, original), "mixed versions")
	} else {
		var response interface{ HTTPStatusCode() int }
		require(errors.As(err, &response) && response.HTTPStatusCode() == 412, "stale transfer should fail")
		require(len(got) <= 8<<20 && bytes.HasPrefix(original, got), "unexpected bytes after failed transfer")
	}
	current := must(client.GetObject(ctx, &s3.GetObjectInput{Bucket: bucket, Key: key}))
	require(aws.ToString(current.VersionId) != *head.VersionId && bytes.Equal(read(current), replacement), "wrong latest version")
}

func checkOverwrite(ctx context.Context, client *s3.Client) {
	bucket := aws.String("overwrite-test")
	must(client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: bucket}))
	must(client.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
		Bucket: bucket, VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled},
	}))
	for _, ranges := range []bool{false, true} {
		overwrite(ctx, client, ranges, false)
		overwrite(ctx, client, ranges, true)
	}
}
