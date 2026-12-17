import java.lang.reflect.InvocationTargetException;
import java.net.URI;
import java.time.Instant;
import java.util.HashMap;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.AwsSessionCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.SdkField;
import software.amazon.awssdk.core.SdkPojo;
import software.amazon.awssdk.core.protocol.MarshallingType;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.core.client.config.SdkAdvancedClientOption;
import software.amazon.awssdk.core.traits.ListTrait;
import software.amazon.awssdk.protocols.jsoncore.JsonNode;
import software.amazon.awssdk.protocols.jsoncore.JsonNodeParser;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3AsyncClient;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.*;
import software.amazon.awssdk.utils.builder.SdkBuilder;

class Scope {
    // Populate generated builders from the shared botocore fixture. Fail on unknown fields.
    static Object build(SdkPojo builder, JsonNode node) {
        var remaining = new HashMap<>(node.asObject());
        remaining.remove("Body");
        remaining.remove("AnnotationPayload");
        for (var field : builder.sdkFields()) {
            var key = switch (field.memberName()) {
                case "DestinationBucket" -> "Bucket";
                case "DestinationKey" -> "Key";
                default -> field.memberName();
            };
            var value = remaining.remove(key);
            if (value != null) field.set(builder, convert(field, value));
        }
        if (!remaining.isEmpty()) throw new AssertionError(builder.getClass().getSimpleName()+remaining.keySet());
        return ((SdkBuilder<?, ?>) builder).build();
    }

    static Object convert(SdkField<?> field, JsonNode node) {
        var type = field.marshallingType();
        if (type == MarshallingType.SDK_POJO) return build(field.constructor().get(), node);
        if (type == MarshallingType.LIST) {
            var member = field.getRequiredTrait(ListTrait.class).memberFieldInfo();
            return node.asArray().stream().map(item -> convert(member, item)).toList();
        }
        if (type == MarshallingType.BOOLEAN) return node.asBoolean();
        if (type == MarshallingType.INTEGER) return Integer.valueOf(node.asNumber());
        if (type == MarshallingType.INSTANT) return Instant.parse(node.asString());
        return node.asString();
    }

    static void probe(S3Client client, JsonNode test) throws Exception {
        var name = test.field("name").orElseThrow().asString();
        var operation = switch (name) {
            case "GetBucketLifecycle", "PutBucketLifecycle", "GetBucketNotification", "PutBucketNotification" ->
                    name + "Configuration";
            default -> name;
        };
        var method = Character.toLowerCase(operation.charAt(0)) + operation.substring(1);
        var params = test.field("params").orElseThrow();
        var model = Class.forName("software.amazon.awssdk.services.s3.model." + operation + "Request");
        var request = build((SdkPojo) model.getMethod("builder").invoke(null), params);
        var body = params.field("Body").or(() -> params.field("AnnotationPayload"));
        if (request instanceof WriteGetObjectResponseRequest response) {
            S3Client s3 = client;
            try {
                var sent = s3.writeGetObjectResponse(response, RequestBody.fromString(body.orElseThrow().asString()));
                System.out.println(name + " " + sent.sdkHttpResponse().statusCode() + " -");
            } catch (S3Exception error) {
                System.out.println(name + " " + error.statusCode() + " " + error.awsErrorDetails().errorCode());
            }
            return;
        }
        try {
            if (request instanceof SelectObjectContentRequest select) {
                var config = client.serviceClientConfiguration();
                try (var async = S3AsyncClient.builder().endpointOverride(config.endpointOverride().orElseThrow())
                        .forcePathStyle(true).region(config.region()).credentialsProvider(config.credentialsProvider()).build()) {
                    var handler = SelectObjectContentResponseHandler.builder().subscriber(event -> {}).build();
                    async.selectObjectContent(select, handler).join();
                    throw new AssertionError("unexpected success for " + name);
                }
            }
            var saved = body.isPresent()
                    ? S3Client.class.getMethod(method, model, RequestBody.class)
                        .invoke(client, request, RequestBody.fromString(body.get().asString()))
                    : S3Client.class.getMethod(method, model).invoke(client, request);
            if (test.field("publisher").isPresent() && saved instanceof S3Response response) {
                var detail = switch (response) {
                    case PutObjectResponse r -> r.versionId();
                    case CreateMultipartUploadResponse r -> r.uploadId();
                    case UploadPartResponse r -> r.eTag();
                    case ListPartsResponse r -> Integer.toString(r.parts().size());
                    case ListMultipartUploadsResponse r -> Integer.toString(r.uploads().size());
                    case CompleteMultipartUploadResponse r -> r.versionId();
                    case AbortMultipartUploadResponse r -> "-";
                    default -> throw new AssertionError(name);
                };
                System.out.println(name + " " + response.sdkHttpResponse().statusCode() + " " + detail);
                return;
            }
            throw new AssertionError("unexpected success for " + name);
        } catch (InvocationTargetException | java.util.concurrent.CompletionException e) {
            if (!(e.getCause() instanceof S3Exception error)) throw e;
            System.out.println(name + " " + error.statusCode() + " " + error.awsErrorDetails().errorCode());
        }
    }

    static S3Client client(String endpoint, String id, String secret, String token) {
        var credentials = token.isEmpty() ? AwsBasicCredentials.create(id, secret)
                : AwsSessionCredentials.create(id, secret, token);
        return S3Client.builder().endpointOverride(URI.create(endpoint)).forcePathStyle(true)
                .overrideConfiguration(c -> c.putAdvancedOption(SdkAdvancedClientOption.DISABLE_HOST_PREFIX_INJECTION, true))
                .disableS3ExpressSessionAuth(true).region(Region.US_EAST_1)
                .credentialsProvider(StaticCredentialsProvider.create(credentials)).build();
    }

    public static void main(String[] args) throws Exception {
        var input = JsonNodeParser.create().parse(System.in);
        try (var manager = client(args[0], input.field("access").orElseThrow().asString(),
                input.field("manager").orElseThrow().asString(), input.field("token").orElseThrow().asString());
             var admin = client(args[0], "test", input.field("admin").orElseThrow().asString(), "")) {
            for (var test : input.field("cases").orElseThrow().asArray()) {
                boolean scoped = test.field("publisher").map(JsonNode::asBoolean).orElse(false) ||
                        "403".equals(test.field("status").orElseThrow().asNumber());
                probe(scoped ? manager : admin, test);
            }
        }
    }
}
