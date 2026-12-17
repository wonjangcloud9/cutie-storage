package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go"
)

func sessionTest(ctx context.Context, cfg aws.Config, endpoint, password, action string) {
	cfg.BaseEndpoint = aws.String(endpoint)
	cfg.Credentials = credentials.NewStaticCredentialsProvider("issuer", password, "")
	var bundle *types.Credentials
	stsClient := sts.NewFromConfig(cfg)
	if action == "AssumeRole" {
		req := &sts.AssumeRoleInput{RoleArn: aws.String("arn:aws:iam::123456789012:role/Archive"), RoleSessionName: aws.String("client+job"), DurationSeconds: aws.Int32(900)}
		_, err := stsClient.AssumeRole(ctx, req)
		var api smithy.APIError
		require(errors.As(err, &api) && api.ErrorCode() == "AccessDenied", "external id required")
		req.ExternalId = aws.String("team+one:local/1")
		bundle = must(stsClient.AssumeRole(ctx, req)).Credentials
	} else {
		bundle = must(stsClient.GetSessionToken(ctx, &sts.GetSessionTokenInput{DurationSeconds: aws.Int32(900)})).Credentials
	}
	cfg.Credentials = credentials.NewStaticCredentialsProvider(aws.ToString(bundle.AccessKeyId),
		aws.ToString(bundle.SecretAccessKey), aws.ToString(bundle.SessionToken))
	identity := must(sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}))
	require(aws.ToString(identity.Account) == "123456789012", "session identity")
	if action == "AssumeRole" {
		require(aws.ToString(identity.Arn) == "arn:aws:sts::123456789012:assumed-role/Archive/client+job", "role arn")
	}
	client := s3.NewFromConfig(cfg, func(o *s3.Options) { o.UsePathStyle = true })
	bucket, key := aws.String("archive"), aws.String("issued")
	data := []byte("temporary")
	must(client.PutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: key, Body: bytes.NewReader([]byte("previous"))}))
	digest := sha256.Sum256(data)
	put := must(s3.NewPresignClient(client).PresignPutObject(ctx, &s3.PutObjectInput{
		Bucket: bucket, Key: key, Tagging: aws.String("unit=issued"),
		Metadata:       map[string]string{"session": "worker"},
		ChecksumSHA256: aws.String(base64.StdEncoding.EncodeToString(digest[:])),
	}))
	for _, attempt := range []struct {
		body   string
		status int
	}{{"temporary", 200}, {"incorrect", 400}} {
		request := must(http.NewRequestWithContext(ctx, put.Method, put.URL, bytes.NewReader([]byte(attempt.body))))
		request.Header = put.SignedHeader.Clone()
		result := must(cfg.HTTPClient.Do(request))
		result.Body.Close()
		require(result.StatusCode == attempt.status, "signed upload checksum")
	}
	require(bytes.Equal(data, read(must(client.GetObject(ctx, &s3.GetObjectInput{Bucket: bucket, Key: key})))), "session object")
	signed := must(s3.NewPresignClient(client).PresignGetObject(ctx, &s3.GetObjectInput{Bucket: bucket, Key: key}))
	request := must(http.NewRequestWithContext(ctx, signed.Method, signed.URL, nil))
	response := must(cfg.HTTPClient.Do(request))
	defer response.Body.Close()
	require(response.StatusCode == 200 && bytes.Equal(data, must(io.ReadAll(response.Body))), "signed session")
	_, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String("outside"), Key: key})
	var api smithy.APIError
	require(errors.As(err, &api) && api.ErrorCode() == "AccessDenied", "session scope")
}
