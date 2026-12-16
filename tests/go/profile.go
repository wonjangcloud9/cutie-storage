package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
)

// Let the SDK resolve both the profile and the two service endpoints.
func profileTest(ctx context.Context, transport *http.Transport, endpoint, key, mode string) {
	local := must(url.Parse(endpoint))
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		require(local.Hostname() == "127.0.0.1" && address == local.Host, "unexpected profile endpoint")
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	cfg := must(config.LoadDefaultConfig(ctx, config.WithHTTPClient(&http.Client{Transport: transport})))
	client := s3.NewFromConfig(cfg, func(o *s3.Options) { o.UsePathStyle = true })
	b, k := aws.String("archive"), aws.String(key)
	_, err := client.PutObject(ctx, &s3.PutObjectInput{Bucket: b, Key: k, Body: bytes.NewReader([]byte(mode))})
	var api smithy.APIError
	if mode == "blocked" {
		require(errors.As(err, &api) && api.ErrorCode() == "ServiceUnavailable", "expected capacity rejection")
	} else if err != nil {
		panic(err)
	}
	require(string(read(must(client.GetObject(ctx, &s3.GetObjectInput{Bucket: b, Key: k})))) == "original", "profile object changed")
	_, err = client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String("outside"), Key: k})
	require(errors.As(err, &api) && api.ErrorCode() == "AccessDenied", "scope")
}
