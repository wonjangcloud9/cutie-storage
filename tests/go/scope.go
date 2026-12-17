package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	smithymiddleware "github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

// Resolve each generated method from the same operation names as the Python matrix.
// A client-side serialization failure must not count as an HTTP denial.
func checkScope(ctx context.Context, transport http.RoundTripper, input string) {
	var suite struct {
		Admin, Access, Manager, Token string
		Cases                         []struct {
			Name      string
			Params    map[string]any
			Status    int
			Publisher bool
		}
	}
	if err := json.Unmarshal([]byte(input), &suite); err != nil {
		panic(err)
	}
	makeClient := func(id, password, token string) *s3.Client {
		return s3.NewFromConfig(aws.Config{Region: "us-east-1", HTTPClient: &http.Client{Transport: transport},
			Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{AccessKeyID: id, SecretAccessKey: password, SessionToken: token}, nil
			})}, func(o *s3.Options) {
			o.UsePathStyle = true
			o.BaseEndpoint = aws.String(os.Args[1])
			o.RetryMaxAttempts = 1
		})
	}
	owner, scoped := makeClient("test", suite.Admin, ""), makeClient(suite.Access, suite.Manager, suite.Token)
	for _, test := range suite.Cases {
		sdk := owner
		if test.Publisher || test.Status == 403 {
			sdk = scoped
		}
		method := reflect.ValueOf(sdk).MethodByName(test.Name)
		request := reflect.New(method.Type().In(1).Elem())
		// Streaming fields are io.Reader values, not JSON strings.
		for _, name := range []string{"Body", "AnnotationPayload"} {
			if value, ok := test.Params[name]; ok {
				delete(test.Params, name)
				request.Elem().FieldByName(name).Set(reflect.ValueOf(strings.NewReader(value.(string))))
			}
		}
		// This SDK models object encryption as a tagged interface, not a JSON struct.
		if update, ok := request.Interface().(*s3.UpdateObjectEncryptionInput); ok {
			member := test.Params["ObjectEncryption"].(map[string]any)
			require(len(member) == 1 && member["SSEKMS"] != nil, "expected SSEKMS")
			kms := &types.ObjectEncryptionMemberSSEKMS{}
			raw := json.NewDecoder(bytes.NewReader(must(json.Marshal(member["SSEKMS"]))))
			raw.DisallowUnknownFields()
			if err := raw.Decode(&kms.Value); err != nil {
				panic(err)
			}
			update.ObjectEncryption = kms
			delete(test.Params, "ObjectEncryption")
		}
		decoder := json.NewDecoder(bytes.NewReader(must(json.Marshal(test.Params))))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(request.Interface()); err != nil {
			panic(fmt.Errorf("%s: %w", test.Name, err))
		}
		result := method.Call([]reflect.Value{reflect.ValueOf(ctx), request})
		err, _ := result[1].Interface().(error)
		if err == nil && test.Publisher && (test.Status == 200 || test.Status == 204) {
			saved := result[0].Elem()
			meta := saved.FieldByName("ResultMetadata").Interface().(smithymiddleware.Metadata)
			raw := middleware.GetRawResponse(meta).(*smithyhttp.Response)
			var detail any
			switch v := result[0].Interface().(type) {
			case *s3.PutObjectOutput:
				detail = aws.ToString(v.VersionId)
			case *s3.CreateMultipartUploadOutput:
				detail = aws.ToString(v.UploadId)
			case *s3.UploadPartOutput:
				detail = aws.ToString(v.ETag)
			case *s3.CompleteMultipartUploadOutput:
				detail = aws.ToString(v.VersionId)
			case *s3.AbortMultipartUploadOutput:
				detail = "-"
			case *s3.ListMultipartUploadsOutput:
				detail = len(v.Uploads)
			case *s3.ListPartsOutput:
				detail = len(v.Parts)
			default:
				panic(test.Name)
			}
			fmt.Println(test.Name, raw.StatusCode, detail)
			continue
		}
		var response *smithyhttp.ResponseError
		var api smithy.APIError
		require(errors.As(err, &response) && errors.As(err, &api), test.Name+" missing service error")
		fmt.Println(test.Name, response.HTTPStatusCode(), api.ErrorCode())
	}
}
