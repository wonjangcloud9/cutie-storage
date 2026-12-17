import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.URI;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.AwsSessionCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3AsyncClient;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.*;

class Hybrid {
    static void require(boolean value, String what) {
        if (!value) throw new AssertionError(what);
    }

    static void checkCopies(S3Client s3, String bucket, String key) {
        var dest = "checksum-copy";
        var copy = s3.copyObject(b -> b.sourceBucket(bucket).sourceKey(key)
                .destinationBucket(bucket).destinationKey(dest).checksumAlgorithm("CRC32C"));
        require("4waSgw==".equals(copy.copyObjectResult().checksumCRC32C()), "copy checksum conversion");
        var upload = s3.createMultipartUpload(b -> b.bucket(bucket).key(dest)
                .checksumAlgorithm("CRC64NVME").checksumType("FULL_OBJECT"));
        var part = s3.uploadPartCopy(b -> b.sourceBucket(bucket).sourceKey(key)
                .destinationBucket(bucket).destinationKey(dest).uploadId(upload.uploadId()).partNumber(1));
        require("rosUhgp5mIg=".equals(part.copyPartResult().checksumCRC64NVME()), "copied part");
        var staged = s3.getPartAsBytes(b -> b.bucket(bucket).key(dest)
                .uploadId(upload.uploadId()).partNumber(1).checksumMode("ENABLED"));
        require("123456789".equals(staged.asUtf8String()) &&
                "rosUhgp5mIg=".equals(staged.response().checksumCRC64NVME()) &&
                "IN_PROGRESS".equals(staged.response().multipartUploadStatusAsString()), "read staged copy");
        var policy = """
            {"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*",
            "Action":"s3:GetIncompleteUpload","Resource":"arn:aws:s3:::%s/*"}]}
            """.formatted(bucket);
        s3.putBucketPolicy(b -> b.bucket(bucket).policy(policy));
        require(policy.equals(s3.getBucketPolicy(b -> b.bucket(bucket)).policy()) &&
                Boolean.FALSE.equals(s3.getBucketPolicyStatus(b -> b.bucket(bucket)).policyStatus().isPublic()),
                "stored private policy");
        java.util.function.Consumer<String> checkError = code -> {
            try {
                s3.getPartAsBytes(b -> b.bucket(bucket).key(dest).uploadId(upload.uploadId()).partNumber(1));
                throw new AssertionError("expected " + code);
            } catch (S3Exception e) {
                require(code.equals(e.awsErrorDetails().errorCode()), "GetPart expected " + code);
            }
        };
        checkError.accept("AccessDenied");
        s3.deleteBucketPolicy(b -> b.bucket(bucket));
        try {
            s3.getBucketPolicy(b -> b.bucket(bucket));
            throw new AssertionError("policy survived deletion");
        } catch (S3Exception e) {
            require("NoSuchBucketPolicy".equals(e.awsErrorDetails().errorCode()), "deleted policy");
        }
        var page = s3.listParts(b -> b.bucket(bucket).key(dest).uploadId(upload.uploadId()));
        var grouped = s3.listMultipartUploads(b -> b.bucket(bucket).prefix("checksum").delimiter("-"));
        require("checksum-".equals(grouped.commonPrefixes().getFirst().prefix()) && grouped.uploads().isEmpty(), "multipart prefix");
        require(page.owner().equals(s3.getBucketAcl(b -> b.bucket(bucket)).owner()), "multipart owner");
        require(page.parts().size() == 1 && "rosUhgp5mIg=".equals(page.parts().getFirst().checksumCRC64NVME()),
                "list checksums");
        s3.abortMultipartUpload(b -> b.bucket(bucket).key(dest).uploadId(upload.uploadId()));
        checkError.accept("NoSuchUpload");
        var kept = s3.getObjectAsBytes(b -> b.bucket(bucket).key(dest).checksumMode("ENABLED"));
        require("123456789".equals(kept.asUtf8String()) && "4waSgw==".equals(kept.response().checksumCRC32C()),
                "aborted copy preserved object");
        var done = s3.createMultipartUpload(b -> b.bucket(bucket).key(dest));
        var extra = s3.uploadPartCopy(b -> b.sourceBucket(bucket).sourceKey(key)
                .destinationBucket(bucket).destinationKey(dest).uploadId(done.uploadId()).partNumber(1));
        var last = CompletedPart.builder().partNumber(1).eTag(extra.copyPartResult().eTag()).build();
        s3.completeMultipartUpload(b -> b.bucket(bucket).key(dest).uploadId(done.uploadId())
                .multipartUpload(m -> m.parts(last)));
        var completed = s3.getPartAsBytes(b -> b.bucket(bucket).key(dest).uploadId(done.uploadId())
                .partNumber(1).range("bytes=1-3"));
        require("234".equals(completed.asUtf8String()) &&
                "bytes 1-3/9".equals(completed.response().contentRange()) &&
                "COMPLETED".equals(completed.response().multipartUploadStatusAsString()), "completed range");
        s3.deleteObject(b -> b.bucket(bucket).key(dest));
    }

    static void checkBatch(S3Client s3) {
        var bucket = "batch-hybrid";
        var key = "결산 + <&>";
        var held = s3.headObject(b -> b.bucket(bucket).key(key));
        var remove = s3.headObject(b -> b.bucket(bucket).key("remove"));
        var locked = ObjectIdentifier.builder().key(key).versionId(held.versionId()).build();
        var stale = ObjectIdentifier.builder().key("remove").eTag("stale").build();
        var current = ObjectIdentifier.builder().key(key).eTag(held.eTag()).build();
        var mixed = s3.deleteObjects(b -> b.bucket(bucket).delete(d -> d.objects(locked, stale, current)));
        require(mixed.errors().size() == 2 && mixed.deleted().size() == 1, "mixed batch");
        require("AccessDenied".equals(mixed.errors().get(0).code())
                && held.versionId().equals(mixed.errors().get(0).versionId()), "held version");
        require("PreconditionFailed".equals(mixed.errors().get(1).code()), "stale ETag");
        var marker = mixed.deleted().get(0);
        require(key.equals(marker.key()) && marker.deleteMarker() && marker.deleteMarkerVersionId() != null,
                "delete marker");

        var undo = ObjectIdentifier.builder().key(key).versionId(marker.deleteMarkerVersionId()).build();
        var quiet = s3.deleteObjects(b -> b.bucket(bucket).checksumAlgorithm(ChecksumAlgorithm.CRC32_C)
                .delete(d -> d.quiet(true).objects(undo, locked)));
        require(quiet.deleted().isEmpty() && quiet.errors().size() == 1
                && "AccessDenied".equals(quiet.errors().get(0).code()), "quiet batch");
        var temporary = ObjectIdentifier.builder().key("remove").versionId(remove.versionId()).build();
        var result = s3.deleteObjects(b -> b.bucket(bucket).checksumAlgorithm(ChecksumAlgorithm.SHA256)
                .delete(d -> d.objects(temporary)));
        require(result.errors().isEmpty() && result.deleted().size() == 1
                && remove.versionId().equals(result.deleted().get(0).versionId()), "permanent delete");
        try {
            var keep = ObjectIdentifier.builder().key("keep").build();
            s3.deleteObjects(b -> b.bucket("protected").delete(d -> d.objects(keep)));
            throw new AssertionError("protected bucket deletion succeeded");
        } catch (S3Exception error) {
            require(error.statusCode() == 403 && "AccessDenied".equals(error.awsErrorDetails().errorCode()),
                    "protected bucket");
        }
    }

    static void bucketSettings(S3Client s3, String bucket) {
        s3.putBucketAccelerateConfiguration(b -> b.bucket(bucket).accelerateConfiguration(c -> c.status("Suspended")));
        require("Suspended".equals(s3.getBucketAccelerateConfiguration(b -> b.bucket(bucket)).statusAsString()),
                "suspended acceleration");
        s3.putBucketRequestPayment(b -> b.bucket(bucket).requestPaymentConfiguration(c -> c.payer("BucketOwner")));
        require("BucketOwner".equals(s3.getBucketRequestPayment(b -> b.bucket(bucket)).payerAsString()), "owner payment");
        s3.putBucketDefaultStorageClass(b -> b.bucket(bucket)
                .defaultStorageClassConfiguration(c -> c.defaultStorageClass("STANDARD")));
        require("STANDARD".equals(s3.getBucketDefaultStorageClass(b -> b.bucket(bucket))
                .defaultStorageClassConfiguration().defaultStorageClassAsString()), "default storage class");

        s3.putBucketWebsite(b -> b.bucket(bucket).websiteConfiguration(c -> c.indexDocument(i -> i.suffix("index.html"))));
        require("index.html".equals(s3.getBucketWebsite(b -> b.bucket(bucket)).indexDocument().suffix()), "website index");
        s3.deleteBucketWebsite(b -> b.bucket(bucket));
        try {
            s3.getBucketWebsite(b -> b.bucket(bucket));
            throw new AssertionError("website survived deletion");
        } catch (S3Exception e) {
            require("NoSuchWebsiteConfiguration".equals(e.awsErrorDetails().errorCode()), "website delete");
        }

        var id = "check";
        var rule = AnalyticsConfiguration.builder().id(id).filter(f -> f.prefix("private/"))
                .storageClassAnalysis(StorageClassAnalysis.builder().build()).build();
        s3.putBucketAnalyticsConfiguration(b -> b.bucket(bucket).id(id).analyticsConfiguration(rule));
        var saved = s3.getBucketAnalyticsConfiguration(b -> b.bucket(bucket).id(id)).analyticsConfiguration();
        require(rule.equals(saved), "analytics configuration");
        var page = s3.listBucketAnalyticsConfigurations(b -> b.bucket(bucket)).analyticsConfigurationList();
        require(page.size() == 1 && rule.equals(page.getFirst()), "analytics list");
        s3.deleteBucketAnalyticsConfiguration(b -> b.bucket(bucket).id(id));
        try {
            s3.getBucketAnalyticsConfiguration(b -> b.bucket(bucket).id(id));
            throw new AssertionError("analytics survived deletion");
        } catch (S3Exception e) {
            require("NoSuchConfiguration".equals(e.awsErrorDetails().errorCode()), "analytics delete");
        }
    }

    static void legacyLifecycle(S3Client adapter, String bucket) {
        var rule = LifecycleRule.builder().id("old").prefix("old/").status("Disabled")
                .abortIncompleteMultipartUpload(a -> a.daysAfterInitiation(7)).build();
        adapter.putBucketLifecycleConfiguration(b -> b.bucket(bucket).lifecycleConfiguration(c -> c.rules(rule)));
        var saved = adapter.getBucketLifecycleConfiguration(b -> b.bucket(bucket)).rules();
        require(saved.size() == 1 && rule.equals(saved.getFirst()), "legacy lifecycle");
    }

    static void legacyNotification(S3Client adapter, String bucket) {
        record LegacyQueue(String id, String queue, String event) {}
        var queue = new LegacyQueue("v1", "arn:cutie:sqs:local:000000000000:reports", "s3:ObjectCreated:Put");
        var config = QueueConfiguration.builder().id(queue.id()).queueArn(queue.queue()).eventsWithStrings(queue.event()).build();
        adapter.putBucketNotificationConfiguration(b -> b.bucket(bucket).notificationConfiguration(c -> c.queueConfigurations(config)));
        var saved = adapter.getBucketNotificationConfiguration(b -> b.bucket(bucket)).queueConfigurations();
        require(saved.size() == 1 && saved.getFirst().events().size() == 1, "legacy queue count");
        var q = saved.getFirst();
        require(queue.equals(new LegacyQueue(q.id(), q.queueArn(), q.eventsAsStrings().getFirst())), "legacy queue");
    }

    static void metadata(S3Client s3, String bucket) {
        s3.createBucketMetadataConfiguration(b -> b.bucket(bucket).metadataConfiguration(c ->
                c.journalTableConfiguration(j -> j.recordExpiration(r -> r.expiration("DISABLED")))));
        var expiration = RecordExpiration.builder().expiration("ENABLED").days(30).build();
        s3.updateBucketMetadataJournalTableConfiguration(b -> b.bucket(bucket)
                .journalTableConfiguration(j -> j.recordExpiration(expiration)));
        s3.updateBucketMetadataInventoryTableConfiguration(b -> b.bucket(bucket)
                .inventoryTableConfiguration(c -> c.configurationState("ENABLED")));
        s3.updateBucketMetadataAnnotationTableConfiguration(b -> b.bucket(bucket)
                .annotationTableConfiguration(c -> c.configurationState("ENABLED")));
        var saved = s3.getBucketMetadataConfiguration(b -> b.bucket(bucket))
                .getBucketMetadataConfigurationResult().metadataConfigurationResult();
        require("ACTIVE".equals(saved.journalTableConfigurationResult().tableStatus()) &&
                expiration.equals(saved.journalTableConfigurationResult().recordExpiration()), "metadata journal");
        require("ENABLED".equals(saved.inventoryTableConfigurationResult().configurationStateAsString()) &&
                "ENABLED".equals(saved.annotationTableConfigurationResult().configurationStateAsString()), "metadata tables");
        s3.deleteBucketMetadataConfiguration(b -> b.bucket(bucket));

        var destination = S3TablesDestination.builder().tableName("mytable")
                .tableBucketArn("arn:aws:s3tables:us-east-1:000000000000:bucket/local").build();
        s3.createBucketMetadataTableConfiguration(b -> b.bucket(bucket)
                .metadataTableConfiguration(c -> c.s3TablesDestination(destination)));
        var table = s3.getBucketMetadataTableConfiguration(b -> b.bucket(bucket)).getBucketMetadataTableConfigurationResult();
        require("ACTIVE".equals(table.status()) && "mytable".equals(table.metadataTableConfigurationResult()
                .s3TablesDestinationResult().tableName()), "metadata table destination");
        s3.deleteBucketMetadataTableConfiguration(b -> b.bucket(bucket));
    }

    static void tiering(S3Client s3, String bucket) {
        var id = "report";
        var plan = IntelligentTieringConfiguration.builder().id(id).status("Enabled")
                .tierings(Tiering.builder().days(90).accessTier("ARCHIVE_ACCESS").build()).build();
        s3.putBucketIntelligentTieringConfiguration(b -> b.bucket(bucket).id(id).intelligentTieringConfiguration(plan));
        var saved = s3.getBucketIntelligentTieringConfiguration(b -> b.bucket(bucket).id(id)).intelligentTieringConfiguration();
        require(plan.equals(saved), "tiering plan");
        var page = s3.listBucketIntelligentTieringConfigurations(b -> b.bucket(bucket)).intelligentTieringConfigurationList();
        require(page.size() == 1 && plan.equals(page.getFirst()), "tiering list");
        s3.deleteBucketIntelligentTieringConfiguration(b -> b.bucket(bucket).id(id));
        try {
            s3.getBucketIntelligentTieringConfiguration(b -> b.bucket(bucket).id(id));
            throw new AssertionError("tiering survived deletion");
        } catch (S3Exception e) {
            require("NoSuchConfiguration".equals(e.awsErrorDetails().errorCode()), "tiering delete");
        }
    }

    static void directory(S3Client s3) {
        var bucket = "directory-sdk";
        s3.createBucket(b -> b.bucket(bucket).createBucketConfiguration(c -> c
                .bucket(d -> d.type("Directory").dataRedundancy("SingleAvailabilityZone"))
                .location(l -> l.type("AvailabilityZone").name("local-1"))));
        var page = s3.listDirectoryBuckets(b -> b.maxDirectoryBuckets(50));
        require(page.buckets().size() == 1 && bucket.equals(page.buckets().getFirst().name()), "directory listing");
        s3.putObject(b -> b.bucket(bucket).key("source"), RequestBody.fromString("directory"));
        s3.renameObject(b -> b.bucket(bucket).key("renamed").renameSource("source").destinationIfNoneMatch("*"));
        var session = s3.createSession(b -> b.bucket(bucket).sessionMode("ReadOnly")).credentials();
        require(!session.sessionToken().isEmpty() && session.expiration().isAfter(java.time.Instant.now()), "directory credentials");
        var credentials = AwsSessionCredentials.create(session.accessKeyId(), session.secretAccessKey(), session.sessionToken());
        var config = s3.serviceClientConfiguration();
        try (var reader = S3Client.builder().endpointOverride(config.endpointOverride().orElseThrow())
                .region(config.region()).forcePathStyle(true).credentialsProvider(StaticCredentialsProvider.create(credentials)).build()) {
            var content = reader.getObjectAsBytes(b -> b.bucket(bucket).key("renamed"));
            require("directory".equals(content.asUtf8String()), "directory session read");
        }
    }

    static void restoreArchive(S3Client s3) {
        var bucket = "restore-sdk";
        var head = s3.headObject(b -> b.bucket(bucket).key("doc"));
        require("ARCHIVE_ACCESS".equals(head.archiveStatusAsString()), "cold archive");
        s3.restoreObject(b -> b.bucket(bucket).key("doc").restoreRequest(RestoreRequest.builder().build()));
        var restored = s3.getObjectAsBytes(b -> b.bucket(bucket).key("doc"));
        require("T".repeat(131072).equals(restored.asUtf8String()), "archive restored");
    }

    static void objectReads(S3Client s3, String bucket) {
        var key = "select.csv";
        var body = "one,1\ntwo,2\n";
        s3.putObject(b -> b.bucket(bucket).key(key), RequestBody.fromString(body));
        var preferred = OwnershipControlsRule.builder().objectOwnership("BucketOwnerPreferred").build();
        s3.putBucketOwnershipControls(b -> b.bucket(bucket).ownershipControls(c -> c.rules(preferred)));
        s3.putBucketAcl(b -> b.bucket(bucket).acl("private"));
        s3.putObjectAcl(b -> b.bucket(bucket).key(key).acl("private"));
        var acl = s3.getBucketAcl(b -> b.bucket(bucket));
        require(acl.grants().equals(s3.getObjectAcl(b -> b.bucket(bucket).key(key)).grants()) &&
                acl.grants().size() == 1 && acl.owner().id().equals(acl.grants().getFirst().grantee().id()) &&
                "FULL_CONTROL".equals(acl.grants().getFirst().permissionAsString()), "owner-only grants");
        var enforced = OwnershipControlsRule.builder().objectOwnership("BucketOwnerEnforced").build();
        s3.putBucketOwnershipControls(b -> b.bucket(bucket).ownershipControls(c -> c.rules(enforced)));
        var torrent = s3.getObjectTorrentAsBytes(b -> b.bucket(bucket).key(key))
                .asString(java.nio.charset.StandardCharsets.ISO_8859_1);
        require(torrent.contains("6:pieces") && torrent.contains("7:privatei1e"), "private torrent");

        var config = s3.serviceClientConfiguration();
        try (var async = S3AsyncClient.builder().endpointOverride(config.endpointOverride().orElseThrow())
                .region(config.region()).credentialsProvider(config.credentialsProvider()).build()) {
            var rows = new java.io.ByteArrayOutputStream();
            var ended = new java.util.concurrent.atomic.AtomicBoolean();
            var visitor = SelectObjectContentResponseHandler.Visitor.builder()
                    .onRecords(e -> rows.writeBytes(e.payload().asByteArray()))
                    .onEnd(e -> ended.set(true)).build();
            async.selectObjectContent(b -> b.bucket(bucket).key(key).expression("SELECT * FROM S3Object")
                    .expressionType("SQL").inputSerialization(i -> i.csv(CSVInput.builder().build()))
                    .outputSerialization(o -> o.csv(CSVOutput.builder().build())),
                    SelectObjectContentResponseHandler.builder().subscriber(visitor).build()).join();
            require(ended.get() && body.equals(rows.toString(java.nio.charset.StandardCharsets.UTF_8)), "select rows");
        }

        var arn = "arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111";
        s3.updateObjectEncryption(b -> b.bucket(bucket).key(key).objectEncryption(o -> o.ssekms(k -> k.kmsKeyArn(arn))));
        var head = s3.headObject(b -> b.bucket(bucket).key(key));
        require("aws:kms".equals(head.serverSideEncryptionAsString()) && arn.equals(head.ssekmsKeyId()), "KMS HEAD");
        var encrypted = s3.getObjectAsBytes(b -> b.bucket(bucket).key(key));
        require("aws:kms".equals(encrypted.response().serverSideEncryptionAsString()) &&
                arn.equals(encrypted.response().ssekmsKeyId()), "KMS GET");
        require(body.equals(encrypted.asUtf8String()), "KMS payload");
    }

    static void inventory(S3Client s3, String bucket) throws Exception {
        var dest = "reports";
        var id = "check";
        var rule = MetricsConfiguration.builder().id(id).filter(f -> f.prefix("private/")).build();
        s3.putBucketMetricsConfiguration(b -> b.bucket(bucket).id(id).metricsConfiguration(rule));
        var read = s3.getBucketMetricsConfiguration(b -> b.bucket(bucket).id(id)).metricsConfiguration();
        require("private/".equals(read.filter().prefix()), "metrics prefix");
        var filters = s3.listBucketMetricsConfigurations(b -> b.bucket(bucket)).metricsConfigurationList();
        require(filters.size() == 1 && id.equals(filters.getFirst().id()), "metrics list");
        s3.deleteBucketMetricsConfiguration(b -> b.bucket(bucket).id(id));
        try {
            s3.getBucketMetricsConfiguration(b -> b.bucket(bucket).id(id));
            throw new AssertionError("metrics delete");
        } catch (S3Exception e) {
            require("NoSuchConfiguration".equals(e.awsErrorDetails().errorCode()), "metrics missing");
        }
        s3.createBucket(b -> b.bucket(dest));
        var plan = InventoryConfiguration.builder().id(id).isEnabled(true)
                .includedObjectVersions("Current").optionalFieldsWithStrings("Size")
                .destination(d -> d.s3BucketDestination(t -> t.bucket("arn:aws:s3:::reports").format("CSV")))
                .schedule(s -> s.frequency("Weekly")).build();
        s3.putBucketInventoryConfiguration(b -> b.bucket(bucket).id(id).inventoryConfiguration(plan));
        var saved = s3.getBucketInventoryConfiguration(b -> b.bucket(bucket).id(id)).inventoryConfiguration();
        require(saved.isEnabled() && "Weekly".equals(saved.schedule().frequencyAsString()), "inventory plan");
        var page = s3.listBucketInventoryConfigurations(b -> b.bucket(bucket)).inventoryConfigurationList();
        require(page.size() == 1 && id.equals(page.getFirst().id()), "inventory list");
        String key = null;
        for (int n = 0; n < 40; n++) {
            var objects = s3.listObjectsV2(b -> b.bucket(dest).prefix(bucket + "/check/data/")).contents();
            if (objects.size() == 1) {
                key = objects.getFirst().key();
                break;
            }
            Thread.sleep(250);
        }
        require(key != null, "inventory delivery");
        var file = key;
        try (var data = s3.getObject(b -> b.bucket(dest).key(file));
             var gzip = new java.util.zip.GZIPInputStream(data)) {
            var text = new String(gzip.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            require(text.equals("\"java-hybrid\",\"archive%20%2B%201.bin\",\"9\"\n"), "inventory data");
        }
        s3.deleteBucketInventoryConfiguration(b -> b.bucket(bucket).id(id));
        try {
            s3.getBucketInventoryConfiguration(b -> b.bucket(bucket).id(id));
            throw new AssertionError("inventory survived deletion");
        } catch (S3Exception e) {
            require("NoSuchConfiguration".equals(e.awsErrorDetails().errorCode()), "inventory delete");
        }
    }

    // Leave a locked object for a second SDK to inspect after offline restore.
    static void checkRetention(S3Client s3) {
        var bucket = "retention-sdk";
        var key = "records/receipt";
        s3.createBucket(b -> b.bucket(bucket).objectLockEnabledForBucket(true));
        s3.headBucket(b -> b.bucket(bucket));
        var buckets = s3.listBuckets(b -> b.prefix(bucket)).buckets();
        require(buckets.size() == 1 && bucket.equals(buckets.get(0).name()), "bucket listing");
        var enc = s3.getBucketEncryption(b -> b.bucket(bucket)).serverSideEncryptionConfiguration();
        require(enc.rules().size() == 1 && "AES256".equals(enc.rules().get(0).applyServerSideEncryptionByDefault().sseAlgorithmAsString()), "default encryption");
        s3.putBucketEncryption(b -> b.bucket(bucket).serverSideEncryptionConfiguration(enc));
        var active = s3.getBucketEncryption(b -> b.bucket(bucket)).serverSideEncryptionConfiguration().rules().get(0);
        require(Boolean.FALSE.equals(active.bucketKeyEnabled()), "explicit encryption");
        var region = s3.getBucketLocation(b -> b.bucket(bucket)).locationConstraintAsString();
        require(region == null || region.isEmpty(), "default location");
        require("Disabled".equals(s3.getBucketAbac(b -> b.bucket(bucket)).abacStatus().statusAsString()), "ABAC");
        require("STANDARD".equals(s3.getBucketDefaultStorageClass(b -> b.bucket(bucket))
                .defaultStorageClassConfiguration().defaultStorageClassAsString()), "default storage class");
        require("BucketOwner".equals(s3.getBucketRequestPayment(b -> b.bucket(bucket)).payerAsString()), "payer");
        require(s3.getBucketAccelerateConfiguration(b -> b.bucket(bucket)).status() == null, "acceleration");

        var rule = LifecycleRule.builder().id("pending").status("Enabled").filter(f -> f.prefix("records/"))
                .abortIncompleteMultipartUpload(a -> a.daysAfterInitiation(7)).build();
        s3.putBucketLifecycleConfiguration(b -> b.bucket(bucket).lifecycleConfiguration(c -> c.rules(rule)));
        var rules = s3.getBucketLifecycleConfiguration(b -> b.bucket(bucket)).rules();
        require(rules.size() == 1 && rule.equals(rules.get(0)), "lifecycle rule");
        s3.deleteBucketLifecycle(b -> b.bucket(bucket));
        try {
            s3.getBucketLifecycleConfiguration(b -> b.bucket(bucket));
            throw new AssertionError("lifecycle survived deletion");
        } catch (S3Exception e) {
            require("NoSuchLifecycleConfiguration".equals(e.awsErrorDetails().errorCode()), "deleted lifecycle");
        }

        s3.putBucketVersioning(b -> b.bucket(bucket).versioningConfiguration(c -> c.status("Enabled")));
        require("Enabled".equals(s3.getBucketVersioning(b -> b.bucket(bucket)).statusAsString()), "versioning");
        var route = ReplicationConfiguration.builder().role("arn:aws:iam::123456789012:role/Copy")
                .rules(ReplicationRule.builder().id("archive").status("Enabled").prefix("docs/")
                        .destination(d -> d.bucket("arn:aws:s3:::backup-documents")).build()).build();
        s3.putBucketReplication(b -> b.bucket(bucket).replicationConfiguration(route));
        require(route.equals(s3.getBucketReplication(b -> b.bucket(bucket)).replicationConfiguration()), "replication");
        s3.deleteBucketReplication(b -> b.bucket(bucket));
        try {
            s3.getBucketReplication(b -> b.bucket(bucket));
            throw new AssertionError("replication survived deletion");
        } catch (S3Exception e) {
            require("ReplicationConfigurationNotFoundError".equals(e.awsErrorDetails().errorCode()), "removed route");
        }
        var lock = ObjectLockConfiguration.builder().objectLockEnabled("Enabled")
                .rule(r -> r.defaultRetention(d -> d.mode("COMPLIANCE").days(1))).build();
        s3.putObjectLockConfiguration(b -> b.bucket(bucket).objectLockConfiguration(lock));
        require(lock.equals(s3.getObjectLockConfiguration(b -> b.bucket(bucket)).objectLockConfiguration()), "lock");
        var saved = s3.putObject(b -> b.bucket(bucket).key(key).serverSideEncryption("AES256")
                .checksumAlgorithm("SHA256"), RequestBody.fromString("receipt"));
        require("AES256".equals(saved.serverSideEncryptionAsString()), "encrypted PUT");
        var version = saved.versionId();
        s3.deleteBucketEncryption(b -> b.bucket(bucket));
        var reset = s3.getBucketEncryption(b -> b.bucket(bucket)).serverSideEncryptionConfiguration().rules().get(0);
        require(reset.bucketKeyEnabled() == null && "AES256".equals(reset.applyServerSideEncryptionByDefault().sseAlgorithmAsString()), "encryption reset");
        require(version != null && !version.isEmpty(), "version");
        var current = s3.listObjects(b -> b.bucket(bucket)).contents();
        require(current.size() == 1 && key.equals(current.get(0).key()) && current.get(0).size() == 7, "objects");
        var versions = s3.listObjectVersions(b -> b.bucket(bucket)).versions();
        require(versions.size() == 1 && version.equals(versions.get(0).versionId()) && versions.get(0).isLatest(), "versions");
        var owner = s3.getBucketAcl(b -> b.bucket(bucket)).owner();
        require(owner.id() != null && owner.equals(current.get(0).owner()) && owner.equals(versions.get(0).owner()), "list owner");
        require(s3.listObjectsV2(b -> b.bucket(bucket)).contents().get(0).owner() == null, "default V2 owner");
        require(owner.equals(s3.listObjectsV2(b -> b.bucket(bucket).fetchOwner(true)).contents().get(0).owner()), "V2 owner");
        var get = GetObjectRetentionRequest.builder().bucket(bucket).key(key).versionId(version).build();
        require("COMPLIANCE".equals(s3.getObjectRetention(get).retention().modeAsString()), "inherited retention");
        var until = java.time.Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).plusSeconds(172800);
        var retention = ObjectLockRetention.builder().mode("COMPLIANCE").retainUntilDate(until).build();
        s3.putObjectRetention(b -> b.bucket(bucket).key(key).versionId(version).retention(retention));
        try {
            s3.putObjectRetention(b -> b.bucket(bucket).key(key).versionId(version).bypassGovernanceRetention(true)
                    .retention(r -> r.mode("COMPLIANCE").retainUntilDate(until.minusSeconds(3600))));
            throw new AssertionError("shortened compliance retention");
        } catch (S3Exception e) {
            require("AccessDenied".equals(e.awsErrorDetails().errorCode()), "compliance bypass");
        }
        require(retention.equals(s3.getObjectRetention(get).retention()), "retention extension");
        s3.putObjectLegalHold(b -> b.bucket(bucket).key(key).versionId(version).legalHold(h -> h.status("ON")));
        var hold = s3.getObjectLegalHold(b -> b.bucket(bucket).key(key).versionId(version)).legalHold();
        require("ON".equals(hold.statusAsString()), "hold");
        try {
            s3.deleteObject(b -> b.bucket(bucket).key(key).versionId(version).bypassGovernanceRetention(true));
            throw new AssertionError("lost retained version");
        } catch (S3Exception e) {
            require("AccessDenied".equals(e.awsErrorDetails().errorCode()), "retention bypass");
        }
        var marker = s3.deleteObject(b -> b.bucket(bucket).key(key));
        var pages = s3.listObjectVersionsPaginator(b -> b.bucket(bucket).maxKeys(1)).iterator();
        var first = pages.next();
        require(marker.versionId().equals(first.nextVersionIdMarker()) && key.equals(first.nextKeyMarker()), "marker");
        var older = pages.next();
        require(!pages.hasNext() && older.versions().size() == 1, "version pagination");
        var item = older.versions().get(0);
        require(version.equals(item.versionId()) && !item.isLatest(), "held version");
        require(item.checksumAlgorithm().equals(java.util.List.of(ChecksumAlgorithm.SHA256))
                && "FULL_OBJECT".equals(item.checksumTypeAsString()), "version digest");
        s3.deleteObject(b -> b.bucket(bucket).key(key).versionId(marker.versionId()));
    }

    public static void main(String[] args) throws Exception {
        var input = new BufferedReader(new InputStreamReader(System.in));
        var credentials = AwsBasicCredentials.create("test", input.readLine());
        var bucket = "java-hybrid";
        var key = "archive + 1.bin";
        boolean virtual = args.length == 3 && args[2].equals("virtual");
        int sizeMiB = args.length == 3 && args[2].equals("streamed") ? 33 : 32;
        var data = new byte[virtual ? 0 : sizeMiB * 1024 * 1024];
        new SecureRandom().nextBytes(data);
        try (var s3 = S3Client.builder().endpointOverride(URI.create(args[0]))
                // Bucketless ListDirectoryBuckets must use the caller credentials.
                .forcePathStyle(!virtual).disableS3ExpressSessionAuth(true).region(Region.US_EAST_1)
                .credentialsProvider(StaticCredentialsProvider.create(credentials)).build()) {
            s3.createBucket(b -> b.bucket(bucket));
            if (virtual) {
                s3.putObject(b -> b.bucket(bucket).key(key), RequestBody.fromString("123456789"));
                checkCopies(s3, bucket, key);
                bucketSettings(s3, bucket);
                inventory(s3, bucket);
                var legacy = "legacy-sdk";
                s3.createBucket(b -> b.bucket(legacy));
                legacyLifecycle(s3, legacy);
                legacyNotification(s3, legacy);
                metadata(s3, bucket);
                tiering(s3, bucket);
                objectReads(s3, bucket);
                restoreArchive(s3);
                return;
            }
            checkRetention(s3);
            var logs = "java-logs";
            s3.createBucket(b -> b.bucket(logs));
            s3.putBucketLogging(b -> b.bucket(bucket).bucketLoggingStatus(l ->
                l.loggingEnabled(t -> t.targetBucket(logs).targetPrefix("s3/"))));
            require(logs.equals(s3.getBucketLogging(b -> b.bucket(bucket)).loggingEnabled().targetBucket()), "log target");
            for (int n = 0; s3.listObjectsV2(b -> b.bucket(logs).prefix("s3/")).contents().isEmpty(); n++) {
                require(n < 50, "access log delivery");
                Thread.sleep(40);
            }
            s3.putBucketLogging(b -> b.bucket(bucket).bucketLoggingStatus(l -> {}));
            var queue = "arn:cutie:sqs:local:000000000000:" + logs;
            var notify = QueueConfiguration.builder().id("java").queueArn(queue)
                    .eventsWithStrings("s3:ObjectCreated:Put").build();
            s3.putBucketNotificationConfiguration(b -> b.bucket(bucket).notificationConfiguration(c -> c.queueConfigurations(notify)));
            require(notify.equals(s3.getBucketNotificationConfiguration(b -> b.bucket(bucket)).queueConfigurations().get(0)), "queue");
            s3.putObject(b -> b.bucket(bucket).key("notice"), RequestBody.fromString("created"));
            require(s3.listObjectsV2(b -> b.bucket(logs).prefix("events/")).keyCount() == 2, "queue delivery");
            s3.putBucketNotificationConfiguration(b -> b.bucket(bucket).notificationConfiguration(c -> {}));
            s3.deleteObject(b -> b.bucket(bucket).key("notice"));
            var rule = CORSRule.builder().allowedOrigins("https://files.example.org").allowedMethods("GET", "PUT")
                    .allowedHeaders("content-type", "x-amz-*").exposeHeaders("ETag").maxAgeSeconds(60).build();
            s3.putBucketCors(b -> b.bucket(bucket).corsConfiguration(c -> c.corsRules(rule)));
            var rules = s3.getBucketCors(b -> b.bucket(bucket)).corsRules();
            require(rules.size() == 1 && rule.equals(rules.get(0)), "CORS round trip");
            s3.deleteBucketCors(b -> b.bucket(bucket));
            var nvme = s3.putObject(b -> b.bucket(bucket).key(key).checksumCRC64NVME("rosUhgp5mIg="),
                    RequestBody.fromString("123456789"));
            require("rosUhgp5mIg=".equals(nvme.checksumCRC64NVME()), "NVME PUT");
            var checked = s3.getObjectAsBytes(b -> b.bucket(bucket).key(key).checksumMode("ENABLED"));
            require("123456789".equals(checked.asUtf8String()) &&
                    nvme.checksumCRC64NVME().equals(checked.response().checksumCRC64NVME()), "NVME GET");
            checkCopies(s3, bucket, key);
            var expires = java.time.Instant.parse("2030-01-01T00:00:00Z");
            var put = s3.putObject(b -> b.bucket(bucket).key(key).acl("bucket-owner-full-control")
                    .contentLanguage("ko-KR").contentEncoding("identity").expires(expires), RequestBody.fromBytes(data));
            require(put.checksumCRC32() != null, "missing default CRC32");
            var bucketTag = Tag.builder().key("team").value("storage").build();
            s3.putBucketTagging(b -> b.bucket(bucket).tagging(t -> t.tagSet(bucketTag)));
            require(s3.getBucketTagging(b -> b.bucket(bucket)).tagSet().equals(java.util.List.of(bucketTag)), "bucket tags");
            s3.putBucketAbac(b -> b.bucket(bucket).abacStatus(a -> a.status("Enabled")));
            require("Enabled".equals(s3.getBucketAbac(b -> b.bucket(bucket)).abacStatus().statusAsString()), "ABAC enabled");
            var bucketRule = """
                {"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*",
                "Action":"s3:DeleteObject","Resource":"arn:aws:s3:::%s/*",
                "Condition":{"StringEquals":{"s3:BucketTag/team":"storage"},"Null":{"s3:if-match":"true"}}}]}
                """.formatted(bucket);
            s3.putBucketPolicy(b -> b.bucket(bucket).policy(bucketRule));
            var guarded = s3.putObject(b -> b.bucket(bucket).key("abac-denied").ifNoneMatch("*"),
                    RequestBody.fromString("protected"));
            try {
                s3.deleteObject(b -> b.bucket(bucket).key("abac-denied"));
                throw new AssertionError("bucket tag did not deny deletion");
            } catch (S3Exception e) {
                require("AccessDenied".equals(e.awsErrorDetails().errorCode()), "bucket tag policy");
            }
            s3.deleteObject(b -> b.bucket(bucket).key("abac-denied").ifMatch(guarded.eTag()));
            s3.deleteBucketPolicy(b -> b.bucket(bucket));
            s3.putBucketAbac(b -> b.bucket(bucket).abacStatus(a -> a.status("Disabled")));
            s3.deleteBucketTagging(b -> b.bucket(bucket));
            var accessBlock = PublicAccessBlockConfiguration.builder().blockPublicAcls(true).ignorePublicAcls(true)
                    .blockPublicPolicy(true).restrictPublicBuckets(true).build();
            s3.putPublicAccessBlock(b -> b.bucket(bucket).publicAccessBlockConfiguration(accessBlock));
            require(accessBlock.equals(s3.getPublicAccessBlock(b -> b.bucket(bucket)).publicAccessBlockConfiguration()), "public accessBlock");
            s3.deletePublicAccessBlock(b -> b.bucket(bucket));
            var ownership = OwnershipControlsRule.builder().objectOwnership("BucketOwnerEnforced").build();
            s3.putBucketOwnershipControls(b -> b.bucket(bucket).ownershipControls(c -> c.rules(ownership)));
            require(s3.getBucketOwnershipControls(b -> b.bucket(bucket)).ownershipControls().rules().contains(ownership), "ownership");
            s3.deleteBucketOwnershipControls(b -> b.bucket(bucket));
            var attrs = s3.getObjectAttributes(b -> b.bucket(bucket).key(key).objectAttributesWithStrings("ObjectSize", "ETag", "Checksum"));
            require(attrs.objectSize() == data.length && attrs.checksum().checksumCRC32().equals(put.checksumCRC32()), "attributes");
            var note = s3.putObjectAnnotation(b -> b.bucket(bucket).key(key).annotationName("review"),
                    RequestBody.fromString("approved"));
            var readNote = s3.getObjectAnnotationAsBytes(b -> b.bucket(bucket).key(key).annotationName("review"));
            require(readNote.asUtf8String().equals("approved") && note.eTag().equals(readNote.response().eTag()), "annotation");
            var annotations = s3.listObjectAnnotations(b -> b.bucket(bucket).key(key));
            require(annotations.annotationCount() == 1 && annotations.annotations().size() == 1, "annotation count");
            s3.deleteObjectAnnotation(b -> b.bucket(bucket).key(key).annotationName("review"));
            var acl = s3.getObjectAcl(b -> b.bucket(bucket).key(key));
            require(acl.owner().equals(s3.getBucketAcl(b -> b.bucket(bucket)).owner()) && acl.grants().size() == 1, "ACL");
            var get = s3.getObjectAsBytes(b -> b.bucket(bucket).key(key).checksumMode(ChecksumMode.ENABLED));
            require("ko-KR".equals(get.response().contentLanguage()) && "identity".equals(get.response().contentEncoding())
                    && expires.equals(get.response().expires()), "stored representation headers");
            require(put.checksumCRC32().equals(get.response().checksumCRC32()), "CRC32 mismatch");
            require(Arrays.equals(data, get.asByteArray()), "GET mismatch");
            try {
                s3.putObject(b -> b.bucket(bucket).key(key).checksumCRC32("AAAAAA=="),
                        RequestBody.fromString("must not replace"));
                throw new AssertionError("invalid checksum accepted");
            } catch (S3Exception error) {
                require("BadDigest".equals(error.awsErrorDetails().errorCode()), "expected BadDigest");
            }
            var preview = s3.headObject(b -> b.bucket(bucket).key(key).responseCacheControl("no-store")
                    .responseContentDisposition("attachment").responseContentLanguage("fr"));
            require("no-store".equals(preview.cacheControl()) && "attachment".equals(preview.contentDisposition())
                    && "fr".equals(preview.contentLanguage()), "HEAD overrides");
            require(put.eTag().equals(s3.headObject(b -> b.bucket(bucket).key(key)).eTag()), "overwrite");
            require(Arrays.equals(data, s3.getObjectAsBytes(b -> b.bucket(bucket).key(key)).asByteArray()),
                    "bad checksum replaced the body");
            var upload = s3.createMultipartUpload(b -> b.bucket(bucket).key(key).acl("bucket-owner-full-control")
                    .checksumAlgorithm(ChecksumAlgorithm.SHA256));
            var parts = new CompletedPart[2];
            var composite = MessageDigest.getInstance("SHA-256");
            for (int i = 0; i < parts.length; i++) {
                int number = i + 1;
                var block = i == 0 ? data : new byte[]{1, 2, 3};
                var part = s3.uploadPart(b -> b.bucket(bucket).key(key).uploadId(upload.uploadId())
                        .partNumber(number).checksumAlgorithm(ChecksumAlgorithm.SHA256), RequestBody.fromBytes(block));
                var digest = MessageDigest.getInstance("SHA-256").digest(block);
                composite.update(digest);
                var hash = Base64.getEncoder().encodeToString(digest);
                require(hash.equals(part.checksumSHA256()), "part SHA256 mismatch");
                parts[i] = CompletedPart.builder().partNumber(number).eTag(part.eTag()).checksumSHA256(hash).build();
            }
            s3.completeMultipartUpload(b -> b.bucket(bucket).key(key).uploadId(upload.uploadId())
                    .multipartUpload(m -> m.parts(parts)));
            var full = s3.getObjectAsBytes(b -> b.bucket(bucket).key(key).checksumMode(ChecksumMode.ENABLED));
            var expected = Base64.getEncoder().encodeToString(composite.digest()) + "-2";
            require(expected.equals(full.response().checksumSHA256()), "composite SHA256 mismatch");
            var joined = full.asByteArray();
            require(joined.length == data.length + 3 && Arrays.equals(data, 0, data.length, joined, 0, data.length),
                    "multipart body mismatch");
            require(Arrays.equals(joined, data.length, joined.length, new byte[]{1, 2, 3}, 0, 3),
                    "multipart suffix mismatch");
            var tail = s3.getObjectAsBytes(b -> b.bucket(bucket).key(key).range("bytes=-3"));
            require(Arrays.equals(tail.asByteArray(), new byte[]{1, 2, 3}), "range mismatch");
            try {
                s3.getObjectAsBytes(b -> b.bucket(bucket).key(key).range("bytes=" + joined.length + "-"));
                throw new AssertionError("accepted range past end");
            } catch (S3Exception e) {
                require(e.statusCode() == 416 && ("bytes */" + joined.length).equals(
                        e.awsErrorDetails().sdkHttpResponse().firstMatchingHeader("Content-Range").orElse("")),
                        "missing unsatisfied range length");
            }
            var tag = Tag.builder().key("team").value("reports").build();
            s3.putObjectTagging(b -> b.bucket(bucket).key(key).tagging(t -> t.tagSet(tag)));
            var query = GetObjectTaggingRequest.builder().bucket(bucket).key(key).build();
            require(s3.getObjectTagging(query).tagSet().equals(java.util.List.of(tag)), "object tag");
            var tagRule = """
                {"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*",
                "Action":"s3:GetObject","Resource":"arn:aws:s3:::%s/*",
                "Condition":{"StringEquals":{"s3:ExistingObjectTag/team":["reports","sealed"]},
                "Null":{"s3:ExistingObjectTag/team":"false"}}},{"Effect":"Deny","Principal":"*",
                "Action":"s3:PutObjectTagging","Resource":"arn:aws:s3:::%s/*",
                "Condition":{"StringNotEquals":{"s3:RequestObjectTag/team":["public","review"]}}}]}
                """.formatted(bucket, bucket);
            s3.putBucketPolicy(b -> b.bucket(bucket).policy(tagRule));
            try {
                s3.getObjectAsBytes(b -> b.bucket(bucket).key(key).range("bytes=-3"));
                throw new AssertionError("tagged object was readable");
            } catch (S3Exception e) {
                require("AccessDenied".equals(e.awsErrorDetails().errorCode()), "tag condition");
            }
            try {
                s3.putObjectTagging(b -> b.bucket(bucket).key(key).tagging(t -> t.tagSet(tag)));
                throw new AssertionError("disallowed tag accepted");
            } catch (S3Exception e) {
                require("AccessDenied".equals(e.awsErrorDetails().errorCode()), "request tag condition");
            }
            var approved = tag.toBuilder().value("review").build();
            s3.putObjectTagging(b -> b.bucket(bucket).key(key).tagging(t -> t.tagSet(approved)));
            require(s3.getObjectTagging(query).tagSet().equals(java.util.List.of(approved)), "permitted tag");
            s3.deleteObjectTagging(b -> b.bucket(bucket).key(key));
            require(Arrays.equals(s3.getObjectAsBytes(b -> b.bucket(bucket).key(key).range("bytes=-3")).asByteArray(),
                    new byte[]{1, 2, 3}), "tag transition");
            s3.deleteBucketPolicy(b -> b.bucket(bucket));
            require(s3.getObjectTagging(query).tagSet().isEmpty(), "object tag delete");
            s3.deleteObject(b -> b.bucket(bucket).key(key));
            s3.deleteBucket(b -> b.bucket(bucket));
            checkBatch(s3);
            directory(s3);
        }
    }
}
