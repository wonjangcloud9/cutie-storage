import java.net.URI;
import java.time.Duration;
import software.amazon.awssdk.services.s3.presigner.S3Presigner;
import java.nio.charset.StandardCharsets;
import software.amazon.awssdk.auth.credentials.*;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.services.sts.StsClient;

class Session {
    public static void main(String[] args) throws Exception {
        var endpoint = URI.create(args[0]);
        var password = new String(System.in.readAllBytes(), StandardCharsets.UTF_8);
        var issuer = StaticCredentialsProvider.create(AwsBasicCredentials.create("issuer", password));
        try (var sts = StsClient.builder().endpointOverride(endpoint).region(Region.US_EAST_1)
                    .credentialsProvider(issuer).build()) {
            var bundle = sts.getSessionToken(r -> r.durationSeconds(900)).credentials();
            var credentials = StaticCredentialsProvider.create(AwsSessionCredentials.create(
                bundle.accessKeyId(), bundle.secretAccessKey(), bundle.sessionToken()));
            try (var child = StsClient.builder().endpointOverride(endpoint).region(Region.US_EAST_1)
                        .credentialsProvider(credentials).build();
                 var s3 = S3Client.builder().endpointOverride(endpoint).region(Region.US_EAST_1)
                        .forcePathStyle(true).credentialsProvider(credentials).build()) {
                if (!"123456789012".equals(child.getCallerIdentity().account())) throw new AssertionError("account");
                s3.putObject(r -> r.bucket("archive").key("issued"), RequestBody.fromString("temporary"));
                if (!"temporary".equals(s3.getObjectAsBytes(r -> r.bucket("archive").key("issued")).asUtf8String()))
                    throw new AssertionError("session object");
                try (var signer = S3Presigner.builder().endpointOverride(endpoint).region(Region.US_EAST_1)
                        .credentialsProvider(credentials).build()) {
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
