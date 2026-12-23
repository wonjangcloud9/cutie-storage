# Kubernetes: autoscaled gateways and replicated shards

The Helm chart in [`deploy/helm/cutie-storage`](../deploy/helm/cutie-storage) has two modes.

| | Default | `cluster.enabled=true` |
| --- | --- | --- |
| Engine | SQLite, one server | `stripe-v1`, experimental |
| Scaling | One pod. Never scale it. | HPA adds and removes gateways |
| Data copies | One volume | 2 data + 1 parity shard on three nodes |
| Largest PUT or part | 768 MiB | 5 GiB |
| Largest multipart object | 768 MiB | 10,000 parts, subject to the catalog notes below |
| External services | None | etcd, 3 to 7 members |

Use the default mode unless you need more than one gateway, tolerance for a lost node, or objects above 768 MiB. The engines do not share data. [Importing a bucket](stripe.md) is an offline step.

## How it scales

- **Gateways are stateless.** They authenticate, encrypt and split objects. A pod holds only the cluster marker and temporary uploads, so the HPA can add or remove one at any time.
- **Shards do not autoscale.** Each of the three roles must stay on its own node. One role can be lost without losing data or stopping writes. Capacity grows by three pods at a time.
- **etcd decides every publication.** Changes that reach one gateway together share a commit, and gateways that write to the same bucket at once retry on the newest catalog. Conditions, policies and locks are evaluated again on each attempt. A result that may already be published is returned as `409 OperationAborted`, never repeated.
- **Scale-in waits for transfers.** A stopping pod serves new connections for `preStopSeconds`, then finishes requests in progress for up to `drainSeconds`. A transfer that needs longer is cut and must be retried by the client.
- **Readiness follows metadata.** `/_ready` answers 503 when the gateway cannot read etcd through a quorum. `/_health` stays 200, because restarting the pod would not help.

## Install

You need Kubernetes 1.28 or later, metrics-server for the HPA, three schedulable nodes, block storage, and a dedicated etcd cluster with client certificates.

1. Create the Secrets. `profile.json` is described in [stripe.md](stripe.md); its paths start with `/run/cutie/`. The server certificate must cover the address clients use.

   ```sh
   kubectl create namespace storage
   head -c 32 /dev/urandom > nodes.key
   kubectl -n storage create secret generic cutie-nodes --from-file=nodes.key
   kubectl -n storage create secret generic cutie-etcd \
     --from-file=ca.crt --from-file=tls.crt --from-file=tls.key
   kubectl -n storage create secret generic cutie-profile \
     --from-file=profile.json --from-file=s3.pem --from-file=s3.key --from-file=body.key
   kubectl -n storage create secret generic cutie-admin \
     --from-literal=CUTIE_ACCESS_KEY=admin \
     --from-literal=CUTIE_SECRET_KEY="$(openssl rand -hex 32)"
   ```

2. Write `values.yaml`.

   ```yaml
   auth: {existingSecret: cutie-admin}
   securityProfile: {existingSecret: cutie-profile}
   cluster:
     enabled: true
     nodeKeySecret: cutie-nodes
     etcd:
       existingSecret: cutie-etcd
       endpoints:
         - https://etcd-0.etcd.storage.svc:2379
         - https://etcd-1.etcd.storage.svc:2379
         - https://etcd-2.etcd.storage.svc:2379
     shards:
       persistence: {size: 500Gi}
     gateway:
       autoscaling: {minReplicas: 2, maxReplicas: 10}
   ```

3. Install, then watch the HPA. The image must contain cluster mode, so until the next release build it from `main` and set `image.repository` and `image.tag`.

   ```sh
   helm install cutie deploy/helm/cutie-storage -n storage -f values.yaml --wait
   kubectl -n storage get hpa,pods -w
   ```

Back up `nodes.key`, `body.key`, etcd and the shard volumes. Objects cannot be read if any key or the catalog is lost.

## Tune the HPA

The default target is 65% of the gateway CPU request. Hashing, encryption and TLS are CPU work, so CPU follows throughput. Slow clients are different: they hold request slots while the processor idles. `cutie_s3_slot_utilization` from `/_cutie/metrics` shows this, as the share of slots in use in the fullest pool. Let Prometheus scrape the gateways with a [metrics token](security.md#지표-수집-전용-토큰), offer the gauge to the HPA with a [Prometheus Adapter](https://github.com/kubernetes-sigs/prometheus-adapter/blob/master/docs/config.md) rule, and add it to the targets. The HPA follows whichever target asks for more gateways. `tests/kubernetes.py --slots` runs this setup and checks that slow downloads alone add a gateway.

```yaml
# Prometheus Adapter
rules:
  custom:
    - seriesQuery: 'cutie_s3_slot_utilization{namespace!="",pod!=""}'
      resources:
        overrides:
          namespace: {resource: namespace}
          pod: {resource: pod}
      metricsQuery: 'max(<<.Series>>{<<.LabelMatchers>>}) by (<<.GroupBy>>)'
---
# Chart values
cluster:
  gateway:
    autoscaling:
      metrics:
        - type: Pods
          pods:
            metric: {name: cutie_s3_slot_utilization}
            target: {type: AverageValue, averageValue: 500m}
```

A gateway runs 64 uploads and 64 downloads at once by default (`CUTIE_WRITE_SLOTS`, `CUTIE_READ_SLOTS`) and answers `503 SlowDown` beyond that. Metrics can still be read when all are taken. If you expect more slow clients per gateway, raise the slots and the memory request together. On Linux a gateway used 0.4 GiB with 60 slow downloads and 0.3 GiB with 60 slow uploads. The peaks were 0.6 and 0.4 GiB.

Clients reuse connections, and a Service or layer 4 load balancer only spreads new ones. So a gateway asks its clients to reconnect after about two minutes (`connections.maxAgeSeconds`, `CUTIE_CONNECTION_SECONDS`), and a gateway that the HPA added gets its share of a steady load. The request travels with a complete response (`Connection: close`), so no transfer is cut. Lower it if the HPA should take effect sooner. Each new connection costs a TLS handshake. An ingress controller that reuses its own connections spreads requests itself.

## Large objects

- Set the client part size from the object size. S3 allows 10,000 parts: 64 MiB parts reach 625 GiB, and 512 MiB parts reach 4.8 TiB.
- With `cluster.garbageCollection` on, the default, bodies above 4 MiB go to the shard nodes while they arrive and need no temporary space. Bodies of unknown length are limited to 32 MiB. With reclamation off, bodies above 32 MiB are first written, encrypted, to the pod's `scratchSize` volume. Then allow for parallel uploads per pod times the part size.
- A read uses two data shards. If one is damaged, unreachable or 100 ms late, the gateway asks for parity and avoids a slow or unreachable node for five seconds. Keep the maintenance pod running, because only its scan checks parity. It checks four times `CUTIE_STRIPE_PIPELINE` small parts at a time, or that many pages of a large one, does not hold up reclamation, and exits a round with an error if data is beyond repair.
- A write needs two of three shard nodes. If one is away, for example while its pod restarts, the gateway leaves a note in etcd, and the maintenance pod starts to add the third shard within about ten seconds of its return, however long it was away. Until then, losing a second node makes this data unreadable. Watch `cutie_stripe_degraded_pages_total` on the gateways, and `cutie_stripe_thin_parts` on the maintenance pod, which counts the parts that still wait.
- With nodes in three zones (`topology.kubernetes.io/zone`), the chart puts one shard role in each, so the cluster survives the loss of a zone. Set `shards.zoneSpread: required` before the installation if a pod should rather stay pending than share a zone, use a storage class with `volumeBindingMode: WaitForFirstConsumer`, and spread etcd in the same way. With `perRole` above 1, check the placement yourself: Kubernetes balances the number of pods per zone, not their roles. Data written while a shard node is away then goes to another node of its role, which may share a zone with a different role. The maintenance pod copies it to its place when the node is back.
- Kubernetes does not look at zones when the HPA removes gateways, so with two of them both can end up in one zone. Use `autoscaling.minReplicas: 3` or more to make that less likely. The chart replaces gateways and the maintenance pod `gateway.replaceAfterSeconds` (30) after their node was found lost, instead of five minutes. In a kind cluster that had both gateways in the lost zone, the first new one served after 86 seconds.
- A rolling update of the shard nodes waits `shards.minReadySeconds` (30) after each pod, so that the maintenance pod can finish first. Raise it if you write a lot during updates. A node drain does not wait that long: before you drain the next node, check that `cutie_stripe_thin_parts` is back near zero. Notes of parts that were deleted meanwhile stay for ten minutes.
- Imports, access logs and more than 20,000 parts per gateway and hour wait for the periodic scan.
- If two of the three shard roles are away at once, requests get `503 ServiceUnavailable`, which SDKs retry. A body above 4 MiB that is already moving, up or down, waits up to 30 seconds for the nodes instead of failing.
- If a shard pod comes back with an empty volume, the maintenance pod notices the new disk within about ten seconds and starts a full scan, which rebuilds its shards. The time of the last complete scan is kept in etcd, so a maintenance pod that restarts often still finishes its rounds. Plan the time by the number of objects: on one test machine a lost disk was rebuilt at about 1,500 small objects per second, or at 400 MiB/s of large ones.
- An object of 10,000 parts, the S3 limit, is no special case. On one test machine it was completed in 0.2 s, copied in 0.16 s, and a read at its end took 5 ms.
- `CUTIE_STRIPE_CACHE_MIB` (default 32) keeps recent catalog leaves and page lists of parts in each gateway. Decoded leaves take a few times that size in memory.
- `CUTIE_STRIPE_PIPELINE` sets how many 4 MiB pages one transfer moves at a time. Each page in flight uses about 10 MiB of memory. A download widens its window only while its client keeps up, and a slow client gets the next page when it asks for it.
- `CUTIE_STRIPE_BUFFERS` (default 64) limits the pages in flight beyond the first of each transfer, for the whole gateway. Without a free place a transfer goes on page by page.

## Add shard nodes

The service keeps running. Every gateway must already run a version with `growTo`. With `antiAffinity: required`, each new pod needs a node of its own.

1. Set `cluster.shards.growTo: 2` and run `helm upgrade --wait`. This adds three shard pods and tells the gateways about them. They do not store anything yet.
2. Set `perRole: 2`, remove `growTo`, and run `helm upgrade --wait --timeout 10m`. A job checks that all shard pods answer, waits until no gateway runs that does not know them, and switches the cluster over. Running gateways follow at once.

The maintenance pod then moves the existing data. It goes through everything twice: first it copies each shard that belongs on a new node, then it removes the copies left behind. So the old volumes get emptier only during the second pass. Its log announces both, and requests go on meanwhile.

If the job fails, the cluster has not changed and stays as after step 1. After step 2, do not roll back to a release from before step 1, because its gateways refuse to start. With `garbageCollection: false` the job cannot see other gateways: check first that no old gateway pod is still terminating. Outside Kubernetes, follow [stripe-cluster.md](stripe-cluster.md).

## Limits to check first

- **Every publication replaces one catalog root per bucket.** Keys and versions live in leaves of up to 64 KiB, so the cost of a change hardly grows with the bucket. Writers to one bucket still take turns at its root. Spread write-heavy data across buckets.
- **The catalog lives in etcd.** A small plain object took about 1 KB across three records in our measurement. Metadata, versions and many parts add to that. With reclamation on, 1 GiB took 30 KB in 256 MiB parts, 35 KB in 64 MiB parts and 81 KB in 8 MiB parts, keys included. etcd also received 10, 6 and 4 writes per part. So prefer large parts for large files. Plan for it, and stay within the etcd quota (2 GiB by default). Enable etcd auto-compaction and defragment on a schedule, because each change leaves an old revision behind.
- **Reclamation needs short gaps between transfers.** A sweep holds new requests until those in progress end, for two seconds at most, and then checks what is still in use. It gives up if a transfer runs longer, so constant long downloads delay it. Uploads in progress do not. Watch shard volume usage.
- **A killed gateway pauses reclamation for up to a minute.** Its marker in etcd expires after 60 seconds.
- **Shard nodes can be added but not removed.** See [Add shard nodes](#add-shard-nodes).
- **Upgrades roll if the stored format is the same.** From commit `e81d3ea` on, `helm upgrade` with a new image replaces the pods one by one while clients write and read. Right after an installation, or after all shard pods started together, first wait `shards.minReadySeconds`: while none of the shard pods counts as available, Kubernetes replaces all of them at once, and then requests fail. Gateways up to `4eff0b7` may close a kept connection just as a request arrives, which SDKs retry. Versions from `20de580` to before `e81d3ea` may also run beside the current one without losing data, but objects that they write during the update can be unreadable until the next full repair check. [`tests/stripe_mixed.py`](../tests/stripe_mixed.py) runs `20de580` beside the current one on every change: both write, repair and collect garbage in one cluster. From a version before `20de580`, scale the gateways and the maintenance pod to zero first, because its collector can delete records that a newer gateway wrote. The changelog will name any later version that needs this again. Back up etcd and the keys before every upgrade while the engine is experimental.
- **Shard traffic has no TLS.** It is authenticated and bodies are encrypted, but sizes and access patterns are visible. Keep the NetworkPolicy and use a CNI that enforces it.

## Reproduce the test

[`tests/kubernetes.py`](../tests/kubernetes.py) creates a disposable kind cluster with three workers, a TLS etcd quorum and metrics-server. It waits for the HPA to add gateways under real load, deletes a shard pod and a gateway, waits for scale-in with traffic still flowing, and verifies every object by SHA-256. With `--rollout` it also restarts all shard nodes and then all gateways in turn, while clients that never retry write and read. No request may fail. With `--upgrade-from IMAGE` it first installs an older image and upgrades it under the same traffic. With `--grow` it goes from three shard nodes to six in the same way. With `--zone-loss` it cuts one of three zones off the network under traffic, brings it back, waits for the repair, cuts off another zone and reads every object. [`tests/stripe_scale.py`](../tests/stripe_scale.py) covers the same behaviour as local processes and adds an 832 MiB part.

```sh
docker build -t cutie-storage:scale-test .
.venv/bin/python tests/kubernetes.py
ETCD_BIN=/opt/etcd/etcd .venv/bin/python tests/stripe_scale.py
```

Both run on one host. Separate machines and sustained load still need their own test.
