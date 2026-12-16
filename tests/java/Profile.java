import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.S3Exception;

// No explicit credentials or endpoint overrides in the client.
class Profile {
    public static void main(String[] args) {
        String key = args[0], mode = args[1];
        try (var s3 = S3Client.builder().forcePathStyle(true).build()) {
            try {
                s3.putObject(r -> r.bucket("archive").key(key), RequestBody.fromString(mode));
                if (mode.equals("blocked")) throw new AssertionError("capacity bypass");
            } catch (S3Exception e) {
                if (!mode.equals("blocked") || e.statusCode() != 503 ||
                        !"ServiceUnavailable".equals(e.awsErrorDetails().errorCode())) throw e;
            }
            var data = s3.getObjectAsBytes(r -> r.bucket("archive").key(key));
            if (!"original".equals(data.asUtf8String())) throw new AssertionError("profile object changed");
            try {
                s3.getObjectAsBytes(r -> r.bucket("outside").key(key));
                throw new AssertionError("session scope");
            } catch (S3Exception e) {
                if (e.statusCode() != 403 || !"AccessDenied".equals(e.awsErrorDetails().errorCode())) throw e;
            }
        }
    }
}
