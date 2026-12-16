import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.InputStreamReader;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.concurrent.CompletionException;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.zip.CRC32;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.async.AsyncRequestBody;
import software.amazon.awssdk.core.async.AsyncResponseTransformer;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3AsyncClient;
import software.amazon.awssdk.services.s3.model.*;

class AsyncHybrid {
    static void require(boolean value, String what) {
        if (!value) throw new AssertionError(what);
    }

    static String crc32Composite(byte[] data) {
        int partSize = 8 * 1024 * 1024;
        var checksum = new CRC32();
        var hashes = ByteBuffer.allocate(5 * Integer.BYTES);
        for (int offset = 0; offset < data.length; offset += partSize) {
            checksum.reset();
            checksum.update(data, offset, Math.min(partSize, data.length - offset));
            hashes.putInt((int) checksum.getValue());
        }
        checksum.reset();
        checksum.update(hashes.array());
        var digest = ByteBuffer.allocate(Integer.BYTES).putInt((int) checksum.getValue());
        return Base64.getEncoder().encodeToString(digest.array()) + "-5";
    }

    static String sha256Composite(byte[] data) throws Exception {
        var whole = MessageDigest.getInstance("SHA-256");
        var part = MessageDigest.getInstance("SHA-256");
        for (int offset = 0; offset < data.length; offset += 8 << 20) {
            part.update(data, offset, Math.min(8 << 20, data.length - offset));
            whole.update(part.digest());
        }
        return Base64.getEncoder().encodeToString(whole.digest()) + "-5";
    }

    // The async PUT future may fail before its AbortMultipartUpload finishes.
    static void awaitCleanup(S3AsyncClient s3, String bucket, String key, String survivor) throws Exception {
        long start = System.nanoTime();
        do {
            var pending = s3.listMultipartUploads(b -> b.bucket(bucket).prefix(key)).join();
            require(!Boolean.TRUE.equals(pending.isTruncated()), "unexpected pagination");
            require(pending.uploads().stream().anyMatch(u -> survivor.equals(u.uploadId())), "unrelated upload removed");
            if (pending.uploads().size() == 1) return;
            Thread.sleep(100);
        } while (System.nanoTime() - start < TimeUnit.SECONDS.toNanos(10));
        throw new AssertionError("failed transfer still pending");
    }

    public static void main(String[] args) throws Exception {
        var input = new BufferedReader(new InputStreamReader(System.in));
        var credentials = AwsBasicCredentials.create("writer", input.readLine());
        var bucket = "java-async";
        var key = "unknown + length.bin";
        var data = new byte[32 * 1024 * 1024 + 3];
        new SecureRandom().nextBytes(data);
        try (var executor = Executors.newSingleThreadExecutor();
             var s3 = S3AsyncClient.builder().endpointOverride(URI.create(args[0]))
                     .forcePathStyle(true).region(Region.US_EAST_1).multipartEnabled(true)
                     .credentialsProvider(StaticCredentialsProvider.create(credentials)).build()) {
            var digest = MessageDigest.getInstance("SHA-256");
            var before = HexFormat.of().formatHex(digest.digest(data));
            var body = AsyncRequestBody.fromInputStream(new ByteArrayInputStream(data), null, executor);
            var put = s3.putObject(b -> b.bucket(bucket).key(key), body).join();
            var expected = crc32Composite(data);
            require(expected.equals(put.checksumCRC32()), "default async composite CRC32");
            var head = s3.headObject(b -> b.bucket(bucket).key(key).checksumMode(ChecksumMode.ENABLED)).join();
            require(head.contentLength() == data.length && expected.equals(head.checksumCRC32()), "async HEAD");
            var other = s3.createMultipartUpload(b -> b.bucket(bucket).key(key)).join();
            try {
                var replacement = AsyncRequestBody.fromInputStream(new ByteArrayInputStream(new byte[data.length]), null, executor);
                s3.putObject(b -> b.bucket(bucket).key(key).ifMatch("\"stale\""), replacement).join();
                throw new AssertionError("stale multipart overwrite accepted");
            } catch (CompletionException e) {
                require(e.getCause() instanceof S3Exception ex && ex.statusCode() == 412, "expected 412: " + e.getCause());
            }
            awaitCleanup(s3, bucket, key, other.uploadId());
            s3.abortMultipartUpload(b -> b.bucket(bucket).key(key).uploadId(other.uploadId())).join();
            require(put.eTag().equals(s3.headObject(b -> b.bucket(bucket).key(key)).join().eTag()), "stale write changed ETag");
            var get = s3.getObject(b -> b.bucket(bucket).key(key), AsyncResponseTransformer.toBytes()).join();
            require(Arrays.equals(data, get.asByteArray()), "async body mismatch");
            data[0] ^= 1;
            var after = HexFormat.of().formatHex(digest.digest(data));
            var update = s3.putObject(b -> b.bucket(bucket).key(key).ifMatch(put.eTag())
                    .checksumAlgorithm(ChecksumAlgorithm.SHA256), AsyncRequestBody.fromBytes(data)).join();
            require(put.versionId() != null && update.versionId() != null && !put.versionId().equals(update.versionId()),
                    "missing or reused version ID");
            require(sha256Composite(data).equals(update.checksumSHA256()), "async composite SHA256");
            var updated = s3.getObject(b -> b.bucket(bucket).key(key), AsyncResponseTransformer.toBytes()).join();
            require(Arrays.equals(data, updated.asByteArray()), "async replacement body mismatch");
            try {
                s3.deleteObject(b -> b.bucket(bucket).key(key)).join();
                throw new AssertionError("writer deleted object");
            } catch (CompletionException e) {
                require(e.getCause() instanceof S3Exception ex && ex.statusCode() == 403, "expected 403: " + e.getCause());
            }
            try {
                var prior = ObjectIdentifier.builder().key(key).versionId(put.versionId()).build();
                var current = ObjectIdentifier.builder().key(key).build();
                s3.deleteObjects(b -> b.bucket(bucket).delete(d -> d.objects(prior, current))).join();
                throw new AssertionError("writer batch deletion accepted");
            } catch (CompletionException e) {
                require(e.getCause() instanceof S3Exception ex && ex.statusCode() == 403, "expected 403: " + e.getCause());
            }
            require(update.eTag().equals(s3.headObject(b -> b.bucket(bucket).key(key)).join().eTag()), "delete changed ETag");
            Files.writeString(Path.of(args[1]), put.versionId() + " " + before + "\n" + update.versionId() + " " + after);
        }
    }
}
