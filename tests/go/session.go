package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

func sessionTest(ctx context.Context, cfg aws.Config, endpoint, password string) {
	cfg.BaseEndpoint = aws.String(endpoint)
	cfg.Credentials = credentials.NewStaticCredentialsProvider("issuer", password, "")
	bundle := must(sts.NewFromConfig(cfg).GetSessionToken(ctx, &sts.GetSessionTokenInput{
		DurationSeconds: aws.Int32(900),
	})).Credentials
	cfg.Credentials = credentials.NewStaticCredentialsProvider(aws.ToString(bundle.AccessKeyId),
		aws.ToString(bundle.SecretAccessKey), aws.ToString(bundle.SessionToken))
	identity := must(sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}))
	require(aws.ToString(identity.Account) == "123456789012", "session identity")
	client := s3.NewFromConfig(cfg, func(o *s3.Options) { o.UsePathStyle = true })
	bucket, key := aws.String("archive"), aws.String("issued")
	data := []byte("temporary")
	must(client.PutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: key, Body: bytes.NewReader(data)}))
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
