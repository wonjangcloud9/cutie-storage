import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Map;
import java.time.Duration;
import software.amazon.awssdk.services.s3.presigner.S3Presigner;
import java.nio.charset.StandardCharsets;
import software.amazon.awssdk.auth.credentials.*;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.services.sts.StsClient;
import software.amazon.awssdk.services.sts.model.*;

class Session {
    public static void main(String[] args) throws Exception {
        var endpoint = URI.create(args[0]);
        var password = new String(System.in.readAllBytes(), StandardCharsets.UTF_8);
        var issuer = StaticCredentialsProvider.create(AwsBasicCredentials.create("issuer", password));
        try (var sts = StsClient.builder().endpointOverride(endpoint).region(Region.US_EAST_1)
                    .credentialsProvider(issuer).build()) {
            boolean delegated = args[1].equals("AssumeRole");
            Credentials bundle;
            if (delegated) {
                var request = AssumeRoleRequest.builder().roleArn("arn:aws:iam::123456789012:role/Archive")
                        .roleSessionName("client+job").durationSeconds(900);
                try {
                    sts.assumeRole(request.build());
                    throw new AssertionError("missing external id");
                } catch (StsException e) {
                    if (!"AccessDenied".equals(e.awsErrorDetails().errorCode())) throw e;
                }
                bundle = sts.assumeRole(request.externalId("team+one:local/1").build()).credentials();
            } else {
                bundle = sts.getSessionToken(r -> r.durationSeconds(900)).credentials();
            }
            var credentials = StaticCredentialsProvider.create(AwsSessionCredentials.create(
                bundle.accessKeyId(), bundle.secretAccessKey(), bundle.sessionToken()));
            try (var child = StsClient.builder().endpointOverride(endpoint).region(Region.US_EAST_1)
                        .credentialsProvider(credentials).build();
                 var s3 = S3Client.builder().endpointOverride(endpoint).region(Region.US_EAST_1)
                        .forcePathStyle(true).credentialsProvider(credentials).build()) {
                var identity = child.getCallerIdentity();
                if (delegated && !"arn:aws:sts::123456789012:assumed-role/Archive/client+job".equals(identity.arn()))
                    throw new AssertionError("role arn");
                if (!"123456789012".equals(identity.account())) throw new AssertionError("account");
                s3.putObject(r -> r.bucket("archive").key("issued"), RequestBody.fromString("previous"));
                try (var signer = S3Presigner.builder().endpointOverride(endpoint).region(Region.US_EAST_1)
                        .credentialsProvider(credentials).build()) {
                    var digest = MessageDigest.getInstance("SHA-256").digest("temporary".getBytes(StandardCharsets.UTF_8));
                    var put = signer.presignPutObject(r -> r.signatureDuration(Duration.ofMinutes(1))
                        .putObjectRequest(o -> o.bucket("archive").key("issued").tagging("unit=issued")
                            .metadata(Map.of("session", "worker")).checksumSHA256(Base64.getEncoder().encodeToString(digest))));
                    var http = HttpClient.newHttpClient();
                    for (var body : new String[] {"temporary", "incorrect"}) {
                        var request = HttpRequest.newBuilder(put.url().toURI()).PUT(HttpRequest.BodyPublishers.ofString(body));
                        put.signedHeaders().forEach((name, values) -> {
                            if (!name.equalsIgnoreCase("host") && !name.equalsIgnoreCase("content-length"))
                                values.forEach(value -> request.header(name, value));
                        });
                        var status = http.send(request.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
                        if (status != ("temporary".equals(body) ? 200 : 400))
                            throw new AssertionError("signed upload status " + status);
                    }
                    if (!"temporary".equals(s3.getObjectAsBytes(r -> r.bucket("archive").key("issued")).asUtf8String()))
                        throw new AssertionError("session object");
                    var url = signer.presignGetObject(r -> r.signatureDuration(Duration.ofMinutes(1))
                            .getObjectRequest(o -> o.bucket("archive").key("issued"))).url();
                    try (var data = url.openStream()) {
                        if (!"temporary".equals(new String(data.readAllBytes(), StandardCharsets.UTF_8)))
                            throw new AssertionError("signed session");
                    }
                }
                try {
                    s3.getObjectAsBytes(r -> r.bucket("outside").key("issued"));
                    throw new AssertionError("session scope");
                } catch (S3Exception e) {
                    if (!"AccessDenied".equals(e.awsErrorDetails().errorCode())) throw e;
                }
            }
        }
    }
}
