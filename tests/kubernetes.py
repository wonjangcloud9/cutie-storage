"""Install the chart's cluster mode on a disposable kind cluster and let the HPA scale it.

Three worker nodes hold one shard role each. Real load through a NodePort makes
the HPA add gateways. The test then loses a shard and a gateway, waits for
scale-in and checks every byte written on the way. Needs docker, kind, kubectl
and helm. All nodes share one host, so this does not measure throughput or
independent failures."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import itertools
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from urllib.request import urlopen

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, ConnectionClosedError

ROOT = Path(__file__).resolve().parents[1]
NS = "cutie"
ETCD = "gcr.io/etcd-development/etcd:v3.7.5"
PROMETHEUS = "prom/prometheus:v3.0.0"
ADAPTER = "registry.k8s.io/prometheus-adapter/prometheus-adapter:v0.12.0"
METRICS = "https://github.com/kubernetes-sigs/metrics-server/releases/download/v0.9.2/components.yaml"


def openssl(work, *args):
    subprocess.run(["openssl", *args], cwd=work, check=True, capture_output=True)


def certificate(work, name, names):
    openssl(work, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}",
            "-keyout", f"{name}.key", "-out", f"{name}.csr")
    (work / "ext").write_text(f"subjectAltName={names}\nextendedKeyUsage=clientAuth,serverAuth\n"
                              "authorityKeyIdentifier=keyid:always\nsubjectKeyIdentifier=hash\n")
    openssl(work, "x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            "-days", "2", "-extfile", "ext", "-out", f"{name}.pem")


ETCD_MANIFEST = f"""
apiVersion: v1
kind: Service
metadata: {{name: etcd, namespace: {NS}}}
spec:
  clusterIP: None
  publishNotReadyAddresses: true
  selector: {{app: etcd}}
  ports: [{{name: client, port: 2379}}, {{name: peer, port: 2380}}]
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {{name: etcd, namespace: {NS}}}
spec:
  replicas: 3
  serviceName: etcd
  podManagementPolicy: Parallel
  selector: {{matchLabels: {{app: etcd}}}}
  template:
    metadata: {{labels: {{app: etcd}}}}
    spec:
      topologySpreadConstraints:
        - {{maxSkew: 1, topologyKey: topology.kubernetes.io/zone, whenUnsatisfiable: DoNotSchedule, labelSelector: {{matchLabels: {{app: etcd}}}}}}
      containers:
        - name: etcd
          image: {ETCD}
          env: [{{name: POD, valueFrom: {{fieldRef: {{fieldPath: metadata.name}}}}}}]
          command:
            - etcd
            - --name=$(POD)
            - --data-dir=/data/etcd
            - --listen-client-urls=https://0.0.0.0:2379
            - --advertise-client-urls=https://$(POD).etcd.{NS}.svc:2379
            - --listen-peer-urls=http://0.0.0.0:2380
            - --initial-advertise-peer-urls=http://$(POD).etcd.{NS}.svc:2380
            - --initial-cluster={",".join(f"etcd-{i}=http://etcd-{i}.etcd.{NS}.svc:2380" for i in range(3))}
            - --client-cert-auth=true
            - --trusted-ca-file=/tls/ca.crt
            - --cert-file=/tls/tls.crt
            - --key-file=/tls/tls.key
          readinessProbe: {{tcpSocket: {{port: 2379}}, periodSeconds: 2}}
          volumeMounts: [{{name: data, mountPath: /data}}, {{name: tls, mountPath: /tls}}]
      volumes:
        - {{name: data, emptyDir: {{}}}}
        - {{name: tls, secret: {{secretName: cutie-etcd}}}}
"""


def monitoring():
    """Prometheus and its adapter, which offers the slot gauge to the HPA as in docs/kubernetes.md."""
    scrape = {"global": {"scrape_interval": "5s"}, "scrape_configs": [{
        "job_name": "cutie", "scheme": "https", "metrics_path": "/_cutie/metrics",
        "authorization": {"credentials_file": "/token/metrics.token"},
        "tls_config": {"ca_file": "/token/ca.pem", "server_name": f"cutie-cutie-storage.{NS}.svc"},
        "kubernetes_sd_configs": [{"role": "pod", "namespaces": {"names": [NS]}}],
        "relabel_configs": [
            {"source_labels": ["__meta_kubernetes_pod_label_app_kubernetes_io_component",
                               "__meta_kubernetes_pod_container_port_name"], "regex": "gateway;s3", "action": "keep"},
            {"source_labels": ["__meta_kubernetes_namespace"], "target_label": "namespace"},
            {"source_labels": ["__meta_kubernetes_pod_name"], "target_label": "pod"}]}]}
    rules = {"rules": [{
        "seriesQuery": 'cutie_s3_slot_utilization{namespace!="",pod!=""}',
        "resources": {"overrides": {"namespace": {"resource": "namespace"}, "pod": {"resource": "pod"}}},
        "metricsQuery": "max(<<.Series>>{<<.LabelMatchers>>}) by (<<.GroupBy>>)"}]}
    rbac = "rbac.authorization.k8s.io"
    account = [{"kind": "ServiceAccount", "name": "monitoring", "namespace": NS}]

    def bind(name, role, subjects=account):
        return {"apiVersion": f"{rbac}/v1", "kind": "ClusterRoleBinding", "metadata": {"name": name},
                "roleRef": {"apiGroup": rbac, "kind": "ClusterRole", "name": role}, "subjects": subjects}

    def role(name, group, resources, verbs):
        return {"apiVersion": f"{rbac}/v1", "kind": "ClusterRole", "metadata": {"name": name},
                "rules": [{"apiGroups": [group], "resources": resources, "verbs": verbs}]}

    def deploy(name, image, arguments, port, mounts, volumes):
        labels = {"app": name}
        return [
            {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": NS},
             "spec": {"selector": {"matchLabels": labels}, "template": {"metadata": {"labels": labels}, "spec": {
                 "serviceAccountName": "monitoring", "volumes": volumes,
                 "containers": [{"name": name, "image": image, "args": arguments, "volumeMounts": mounts,
                                 "ports": [{"containerPort": port}]}]}}}},
            {"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "namespace": NS},
             "spec": {"selector": labels, "ports": [{"port": 443 if port == 6443 else port, "targetPort": port}]}}]

    settings = {"name": "config", "configMap": {"name": "monitoring"}}
    items = [
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "monitoring", "namespace": NS}},
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "monitoring", "namespace": NS},
         "data": {"prometheus.yml": json.dumps(scrape), "adapter.yml": json.dumps(rules)}},
        role("cutie-monitoring", "", ["pods", "namespaces"], ["get", "list", "watch"]),
        role("cutie-slot-metrics", "custom.metrics.k8s.io", ["*"], ["*"]),
        bind("cutie-monitoring", "cutie-monitoring"), bind("cutie-delegator", "system:auth-delegator"),
        bind("cutie-slot-metrics", "cutie-slot-metrics", [
            {"kind": "ServiceAccount", "name": "horizontal-pod-autoscaler", "namespace": "kube-system"}]),
        {"apiVersion": f"{rbac}/v1", "kind": "RoleBinding",
         "metadata": {"name": "cutie-auth-reader", "namespace": "kube-system"}, "subjects": account,
         "roleRef": {"apiGroup": rbac, "kind": "Role", "name": "extension-apiserver-authentication-reader"}},
        *deploy("prometheus", PROMETHEUS, ["--config.file=/config/prometheus.yml"], 9090,
                [{"name": "config", "mountPath": "/config"}, {"name": "token", "mountPath": "/token"}],
                [settings, {"name": "token", "secret": {"secretName": "cutie-metrics"}}]),
        *deploy("adapter", ADAPTER, [
            "--cert-dir=/tmp/cert", "--secure-port=6443", f"--prometheus-url=http://prometheus.{NS}.svc:9090/",
            "--metrics-relist-interval=15s", "--config=/config/adapter.yml"], 6443,
            [{"name": "config", "mountPath": "/config"}, {"name": "tmp", "mountPath": "/tmp"}],
            [settings, {"name": "tmp", "emptyDir": {}}]),
        {"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
         "metadata": {"name": "v1beta1.custom.metrics.k8s.io"},
         "spec": {"group": "custom.metrics.k8s.io", "version": "v1beta1", "insecureSkipTLSVerify": True,
                  "groupPriorityMinimum": 100, "versionPriority": 100,
                  "service": {"name": "adapter", "namespace": NS}}}]
    return json.dumps({"apiVersion": "v1", "kind": "List", "items": items})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", default="cutie-storage:scale-test", help="local image, already built")
    parser.add_argument("--kind", default="kind")
    parser.add_argument("--helm", default="helm")
    parser.add_argument("--slots", action="store_true",
                        help="then scale on request slots alone, through Prometheus and its adapter")
    parser.add_argument("--rollout", action="store_true",
                        help="also restart all shard nodes and gateways in turn, with clients that never retry")
    parser.add_argument("--zone-loss", action="store_true",
                        help="then cut one zone of three off the network, bring it back and cut off another one")
    parser.add_argument("--grow", action="store_true",
                        help="also grow from three shard nodes to six, with clients that never retry")
    parser.add_argument("--upgrade-from", metavar="IMAGE", help="install this older image and upgrade it under load first")
    parser.add_argument("--keep", action="store_true", help="leave the cluster running for inspection")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Enable assertions")
    name = "cutie-test-" + secrets.token_hex(3)
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder).resolve()
        env = dict(os.environ, KUBECONFIG=str(work / "kubeconfig"))

        def run(*cmd, stdin=None, quiet=True):
            r = subprocess.run(list(map(str, cmd)), env=env, input=stdin, text=True, capture_output=quiet)
            assert r.returncode == 0, f"{cmd[:4]}: {(r.stderr or '')[-3000:]}"
            return r.stdout

        def kubectl(*cmd, stdin=None):
            return run("kubectl", "-n", NS, *cmd, stdin=stdin)

        def step(text, begin=time.monotonic()):
            print(f"[{time.monotonic() - begin:5.0f}s] {text}", flush=True)

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        mapping = {"containerPort": 30443, "hostPort": port, "listenAddress": "127.0.0.1"}
        config = {"kind": "Cluster", "apiVersion": "kind.x-k8s.io/v1alpha4",
                  "nodes": [{"role": "control-plane", "extraPortMappings": [mapping]}] + [
                      # Two nodes in one zone are a trap for shards that only avoid the same node.
                      {"role": "worker", "labels": {"topology.kubernetes.io/zone": zone}}
                      for zone in ("aabc" if args.zone_loss else "abc")]}
        try:
            run(args.kind, "create", "cluster", "--name", name, "--wait", "120s", "--config", "-", stdin=json.dumps(config))
            for image in filter(None, (args.image, args.upgrade_from)):
                run(args.kind, "load", "docker-image", image, "--name", name)
            step(f"kind cluster with {len(config['nodes']) - 1} workers in three zones")

            openssl(work, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Test CA",
                    "-keyout", "ca.key", "-out", "ca.pem", "-addext", "basicConstraints=critical,CA:true",
                    "-addext", "subjectKeyIdentifier=hash", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
            certificate(work, "etcd", f"DNS:*.etcd.{NS}.svc")
            certificate(work, "s3", f"IP:127.0.0.1,DNS:cutie-cutie-storage.{NS}.svc")
            for key in ("body.key", "nodes.key"):
                (work / key).write_bytes(os.urandom(32))
            (work / "profile.json").write_text(json.dumps(dict(
                certificate="/run/cutie/s3.pem", private_key="/run/cutie/s3.key", db_key_file="/run/cutie/body.key",
                metrics_token_file="/run/cutie/metrics.token", users=[], protected_buckets=[], hybrid_only=False)))
            (work / "metrics.token").write_text(secrets.token_hex(32))
            secret = secrets.token_hex(24)
            run("kubectl", "create", "namespace", NS)
            files = lambda *pairs: [f"--from-file={k}={work / v}" for k, v in pairs]
            kubectl("create", "secret", "generic", "cutie-etcd",
                    *files(("ca.crt", "ca.pem"), ("tls.crt", "etcd.pem"), ("tls.key", "etcd.key")))
            kubectl("create", "secret", "generic", "cutie-nodes", *files(("nodes.key", "nodes.key")))
            kubectl("create", "secret", "generic", "cutie-profile",
                    *files(*((f, f) for f in ("profile.json", "s3.pem", "s3.key", "body.key", "metrics.token"))))
            kubectl("create", "secret", "generic", "cutie-admin", "--from-literal=CUTIE_ACCESS_KEY=test",
                    f"--from-literal=CUTIE_SECRET_KEY={secret}")
            kubectl("apply", "-f", "-", stdin=ETCD_MANIFEST)
            run("kubectl", "apply", "-f", METRICS)
            run("kubectl", "-n", "kube-system", "patch", "deployment", "metrics-server", "--type=json", "-p",
                json.dumps([{"op": "add", "path": "/spec/template/spec/containers/0/args/-", "value": v}
                            for v in ("--kubelet-insecure-tls",)]))
            kubectl("rollout", "status", "statefulset/etcd", "--timeout=180s")
            step("TLS etcd quorum")

            repository, tag = args.image.rsplit(":", 1)
            values = {
                "image": dict(zip(("repository", "tag"), (args.upgrade_from or args.image).rsplit(":", 1)), pullPolicy="Never"),
                "auth": {"existingSecret": "cutie-admin"}, "securityProfile": {"existingSecret": "cutie-profile"},
                "cluster": {
                    "enabled": True, "nodeKeySecret": "cutie-nodes",
                    "etcd": {"existingSecret": "cutie-etcd",
                             "endpoints": [f"https://etcd-{i}.etcd.{NS}.svc:2379" for i in range(3)]},
                    "shards": {"persistence": {"size": "5Gi"}, "resources": {"requests": {"cpu": "50m", "memory": "64Mi"}}},
                    "maintenance": {"collectSeconds": 10},
                    # A small CPU request makes modest test traffic count as load.
                    "gateway": {
                        "preStopSeconds": 5, "drainSeconds": 60, "scratchSize": "5Gi",
                        "resources": {"requests": {"cpu": "100m", "memory": "128Mi"}},
                        "autoscaling": {"minReplicas": 2, "maxReplicas": 5, "behavior": {
                            "scaleUp": {"stabilizationWindowSeconds": 0,
                                        "policies": [{"type": "Pods", "value": 2, "periodSeconds": 15}]},
                            "scaleDown": {"stabilizationWindowSeconds": 15,
                                          "policies": [{"type": "Pods", "value": 2, "periodSeconds": 15}]}}},
                    },
                },
            }
            if args.grow:
                # Six shard pods share three workers.
                values["cluster"]["shards"]["antiAffinity"] = "preferred"
            (work / "values.json").write_text(json.dumps(values))
            run(args.helm, "install", "cutie", ROOT / "deploy/helm/cutie-storage", "-n", NS, "-f", work / "values.json",
                "--wait", "--timeout", "5m")
            kubectl("apply", "-f", "-", stdin=json.dumps({
                "apiVersion": "v1", "kind": "Service", "metadata": {"name": "outside"},
                "spec": {"type": "NodePort", "ports": [{"port": 9000, "targetPort": "s3", "nodePort": 30443}],
                         "selector": {"app.kubernetes.io/instance": "cutie", "app.kubernetes.io/component": "gateway"}}}))
            pods = json.loads(kubectl("get", "pods", "-o", "json"))["items"]
            shard_nodes = {p["spec"]["nodeName"] for p in pods if p["metadata"]["labels"].get("app.kubernetes.io/component") == "shard"}
            assert len(shard_nodes) == 3, shard_nodes
            zones = {}
            for node in json.loads(kubectl("get", "nodes", "-o", "json"))["items"]:
                zones.setdefault(node["metadata"]["labels"].get("topology.kubernetes.io/zone"), []).append(node["metadata"]["name"])
            spread = {zone for zone, nodes in zones.items() if zone and shard_nodes & set(nodes)}
            assert len(spread) == 3, (shard_nodes, zones)
            step("chart installed, one shard role per zone")

            def connect(attempts=4, **timeouts):
                # Each client opens its own connection, so kube-proxy spreads them.
                return boto3.client(
                    "s3", endpoint_url=f"https://127.0.0.1:{port}", verify=str(work / "ca.pem"), region_name="us-east-1",
                    aws_access_key_id="test", aws_secret_access_key=secret,
                    config=Config(signature_version="s3v4", s3={"addressing_style": "path"}, **{"read_timeout": 60, **timeouts},
                                  retries={"total_max_attempts": attempts, "mode": "standard"}))

            # The node port exists before kube-proxy routes it.
            tls = ssl.create_default_context(cafile=work / "ca.pem")
            for attempt in range(60):
                try:
                    with urlopen(f"https://127.0.0.1:{port}/_ready", context=tls, timeout=5) as r:
                        assert r.status == 200
                    break
                except OSError:
                    if attempt == 59:
                        raise
                    time.sleep(1)
            first = connect()
            first.create_bucket(Bucket="scale")

            def ready():
                out = kubectl("get", "deployment", "cutie-cutie-storage-gateway", "-o", "jsonpath={.status.readyReplicas}")
                return int(out or 0)

            def until(check, seconds, jobs):
                end = time.monotonic() + seconds
                while not check():
                    for job in jobs:
                        if job.done():
                            job.result()
                    if time.monotonic() > end:
                        raise AssertionError(kubectl("describe", "hpa") + kubectl("get", "pods", "-o", "wide"))
                    time.sleep(2)

            def undisturbed(label, change, cut=None):
                """Make a change while clients write and read. Without SDK retries
                one refused, cut or unreadable request fails the test. Older gateways
                may close a connection just as a request arrives: count that in `cut`."""
                over, counted = threading.Event(), []

                def send(call, **params):
                    try:
                        return call(Bucket="scale", **params)
                    except ConnectionClosedError as e:
                        if cut is None:
                            raise
                        cut.append(e)
                        return call(Bucket="scale", **params)

                def pour(client):
                    strict, recent, reads, n = connect(attempts=1), [], 0, 0
                    while not over.is_set():
                        key, body = f"rollout/{label}{client}/{n}", os.urandom(256 * 1024)
                        send(strict.put_object, Key=key, Body=body)
                        recent.append((key, hashlib.sha256(body).hexdigest()))
                        # Mostly the newest, which are the ones that may lack a shard.
                        for key, digest in recent[-3:] + recent[:: max(1, len(recent) // 3)]:
                            got = send(strict.get_object, Key=key)["Body"].read()
                            assert hashlib.sha256(got).hexdigest() == digest, key
                            reads += 1
                        n += 1
                        time.sleep(0.05)
                    # Nothing may be missing in the end either.
                    for key, digest in recent:
                        got = send(strict.get_object, Key=key)["Body"].read()
                        assert hashlib.sha256(got).hexdigest() == digest, key
                    counted.append((n, reads))

                with ThreadPoolExecutor(4) as pool:
                    jobs = [pool.submit(pour, n) for n in range(4)]
                    try:
                        change()
                        # The last old pod may still drain.
                        time.sleep(15)
                    finally:
                        over.set()
                    for job in jobs:
                        job.result()
                writes, reads = map(sum, zip(*counted))
                return f"{writes} writes and {reads} reads without a retry"

            if args.upgrade_from:
                def upgrade():
                    values["image"].update(repository=repository, tag=tag)
                    (work / "values.json").write_text(json.dumps(values))
                    run(args.helm, "upgrade", "cutie", ROOT / "deploy/helm/cutie-storage", "-n", NS,
                        "-f", work / "values.json")
                    for part in ("deployment/cutie-cutie-storage-gateway", "deployment/cutie-cutie-storage-maintenance",
                                 "statefulset/cutie-cutie-storage-shard"):
                        kubectl("rollout", "status", part, "--timeout=400s")

                # Kubernetes replaces all pods that are younger than minReadySeconds at
                # once, because they do not count as available yet.
                kubectl("wait", "statefulset/cutie-cutie-storage-shard", "--timeout=120s",
                        "--for=jsonpath={.status.availableReplicas}=3")
                cut = []
                begin = undisturbed("u", upgrade, cut)
                images = set(kubectl("get", "pods", "-l", "app.kubernetes.io/instance=cutie", "-o",
                                     "jsonpath={.items[*].spec.containers[0].image}").split())
                assert images == {args.image}, images
                step(f"upgraded {args.upgrade_from} in place, {begin}, {len(cut)} connections cut by old gateways")
            written, guard, stop = {}, threading.Lock(), threading.Event()
            light = threading.Event()
            counts = {"pairs": 0, "bytes": 0}

            def worker(n):
                i = 0
                while not stop.is_set():
                    # Reconnect often enough to reach gateways that joined later.
                    s3 = connect()
                    for _ in range(4):
                        if stop.is_set():
                            break
                        key, body = f"{n}/{i % 6}", os.urandom(4 * 1024**2)
                        s3.put_object(Bucket="scale", Key=key, Body=body)
                        got = s3.get_object(Bucket="scale", Key=key)["Body"].read()
                        assert got == body, key
                        with guard:
                            written[key] = hashlib.sha256(body).hexdigest()
                            counts["pairs"] += 1
                            counts["bytes"] += len(body)
                        i += 1
                        if light.is_set():
                            if n >= 2:
                                return
                            time.sleep(2)
                    s3.close()

            until(lambda: ready() == 2, 180, [])
            with ThreadPoolExecutor(8) as pool:
                jobs = [pool.submit(worker, n) for n in range(8)]
                try:
                    until(lambda: ready() >= 4, 240, jobs)
                    step(f"HPA scaled gateways 2 -> {ready()} under load, {counts['pairs']} verified PUT/GET pairs")
                    kubectl("delete", "pod", "cutie-cutie-storage-shard-1", "--wait=false")
                    pod = kubectl("get", "pods", "-l", "app.kubernetes.io/component=gateway", "-o", "jsonpath={.items[0].metadata.name}")
                    kubectl("delete", "pod", pod, "--wait=false")
                    before = counts["pairs"]
                    until(lambda: counts["pairs"] > before + 24, 90, jobs)
                    kubectl("rollout", "status", "statefulset/cutie-cutie-storage-shard", "--timeout=120s")
                    step("one shard and one gateway replaced while traffic continued")
                    light.set()
                    until(lambda: ready() == 2, 300, jobs)
                    step("HPA scaled back to 2 with traffic still flowing")
                finally:
                    stop.set()
                for job in jobs:
                    job.result()
            for key, digest in written.items():
                assert hashlib.sha256(first.get_object(Bucket="scale", Key=key)["Body"].read()).hexdigest() == digest, key
            if args.rollout:
                for kind, target in (("shard node", "statefulset/cutie-cutie-storage-shard"),
                                     ("gateway", "deployment/cutie-cutie-storage-gateway")):
                    def restart():
                        kubectl("rollout", "restart", target)
                        kubectl("rollout", "status", target, "--timeout=400s")

                    step(f"every {kind} restarted in turn, {undisturbed(kind[0], restart)}")
            if args.grow:
                def change(**shards):
                    values["cluster"]["shards"].update(shards)
                    (work / "values.json").write_text(json.dumps(values))
                    return subprocess.run([args.helm, "upgrade", "cutie", ROOT / "deploy/helm/cutie-storage", "-n", NS,
                                           "-f", work / "values.json", "--wait", "--timeout", "4m"],
                                          env=env, capture_output=True, text=True)

                def pages(i):
                    return int(kubectl("exec", f"cutie-cutie-storage-shard-{i}", "--", "sh", "-c",
                                       "find /data/shards -name '*.shard' | wc -l"))

                def grow():
                    for shards in (dict(growTo=2), dict(growTo=0, perRole=2)):
                        done = change(**shards)
                        assert done.returncode == 0, done.stderr[-2000:]

                pods = lambda: json.loads(kubectl("get", "statefulset", "cutie-cutie-storage-shard", "-o", "json"))["spec"]["replicas"]
                begin = undisturbed("w", grow)
                assert pods() == 6 and all(pages(i) for i in range(6)), [pages(i) for i in range(6)]
                step(f"three shard nodes became six, {begin}")
            if args.slots:
                kubectl("create", "secret", "generic", "cutie-metrics",
                        *files(("metrics.token", "metrics.token"), ("ca.pem", "ca.pem")))
                run("kubectl", "apply", "-f", "-", stdin=monitoring())
                for part in ("prometheus", "adapter"):
                    kubectl("rollout", "status", f"deployment/{part}", "--timeout=240s")
                scaling = values["cluster"]["gateway"]["autoscaling"]
                scaling["targetCPUUtilizationPercentage"] = ""
                scaling["metrics"] = [{"type": "Pods", "pods": {
                    "metric": {"name": "cutie_s3_slot_utilization"},
                    "target": {"type": "AverageValue", "averageValue": "500m"}}}]
                (work / "values.json").write_text(json.dumps(values))
                run(args.helm, "upgrade", "cutie", ROOT / "deploy/helm/cutie-storage", "-n", NS,
                    "-f", work / "values.json", "--wait", "--timeout", "5m")
                first.put_object(Bucket="scale", Key="slow", Body=bytes(192 * 1024**2))
                enough = threading.Event()

                def dawdle(_):
                    body = connect().get_object(Bucket="scale", Key="slow")["Body"]
                    while not enough.is_set() and body.read(256 * 1024):
                        time.sleep(1)
                    body.close()

                until(lambda: ready() == 2, 180, [])
                # 96 of 128 slots on two gateways: 75%, above the target of 50%.
                with ThreadPoolExecutor(96) as pool:
                    jobs = [pool.submit(dawdle, n) for n in range(96)]
                    try:
                        begin = time.monotonic()
                        until(lambda: ready() >= 3, 180, jobs)
                        step(f"slow downloads alone scaled gateways 2 -> {ready()} by their slots")
                        # They last longer than the time limit for idle peers.
                        until(lambda: time.monotonic() - begin > 100, 110, jobs)
                    finally:
                        enough.set()
                    for job in jobs:
                        job.result()
            if args.zone_loss:
                def cut(zone, off):
                    """Drop every packet from and to the nodes of a zone, as if it lost its network."""
                    for node in zones[zone]:
                        # kubelet talks to the control plane over IPv6.
                        for tool, (table, chain, way) in itertools.product(
                                ("iptables", "ip6tables"), (("raw", "PREROUTING", "-i"), ("mangle", "POSTROUTING", "-o"))):
                            run("docker", "exec", node, tool, "-t", table, "-I" if off else "-D", chain, way, "eth0", "-j", "DROP")

                def shards():
                    return [int(kubectl("exec", f"cutie-cutie-storage-shard-{i}", "--", "sh", "-c",
                                        "find /data/shards -name '*.shard' | wc -l")) for i in range(3)]

                kept, slowest, failed, over = {}, [0.0], [0], threading.Event()

                def serve(n):
                    i = 0
                    while not over.is_set():
                        # A client that gives up on a silent gateway and tries another one.
                        s3 = connect(attempts=10, connect_timeout=2, read_timeout=10)
                        for _ in range(8):
                            key, body = f"zone/{n}/{i}", os.urandom((i % 3 * 4 + 1) * 1024**2)
                            begin = time.monotonic()
                            while True:
                                try:
                                    s3.put_object(Bucket="scale", Key=key, Body=body)
                                    assert s3.get_object(Bucket="scale", Key=key)["Body"].read() == body, key
                                    break
                                except (BotoCoreError, ClientError):
                                    # Nobody answers while all gateways are in the lost zone.
                                    failed[0] += 1
                                    if time.monotonic() - begin > 150:
                                        raise
                            with guard:
                                slowest[0] = max(slowest[0], time.monotonic() - begin)
                                kept[key] = hashlib.sha256(body).hexdigest()
                            i += 1
                            time.sleep(0.2)
                        s3.close()

                def verify(what):
                    s3 = connect(attempts=10, connect_timeout=2, read_timeout=10)
                    for key, digest in what.items():
                        got = s3.get_object(Bucket="scale", Key=key)["Body"].read()
                        assert hashlib.sha256(got).hexdigest() == digest, key

                with ThreadPoolExecutor(4) as pool:
                    jobs = [pool.submit(serve, n) for n in range(4)]
                    try:
                        until(lambda: len(kept) > 40, 120, jobs)
                        def homes():
                            """The zones of the gateways that answer."""
                            pods = json.loads(kubectl("get", "pods", "-l", "app.kubernetes.io/component=gateway", "-o", "json"))["items"]
                            return sorted(zone for zone, nodes in zones.items() for p in pods if p["spec"]["nodeName"] in nodes)

                        at = homes()
                        slowest[0] = 0.0
                        cut("a", True)
                        before = len(kept)
                        time.sleep(120)
                        until(lambda: len(kept) > before + 80, 60, jobs)
                        verify(dict(written) | dict(kept))
                        step(f"zone a cut off, {len(kept) - before} objects written meanwhile, "
                             f"gateways were in {at}, are in {homes()}, the slowest write and read took {slowest[0]:.1f} s, "
                             f"{failed[0]} requests failed after all SDK retries")
                        if set(at) != {"a"}:
                            assert slowest[0] < 60, slowest
                        cut("a", False)
                    finally:
                        over.set()
                    for job in jobs:
                        job.result()
                # The zone brings back a shard node that missed those objects.
                kubectl("wait", "pod", "--all", "--for=condition=Ready", "--timeout=180s", "-l", "app.kubernetes.io/component=shard")
                until(lambda: len(set(shards())) == 1, 180, [])
                time.sleep(15)
                cut("b", True)
                verify(dict(written) | dict(kept))
                cut("b", False)
                step(f"zone a repaired, then zone b cut off: all {len(written) + len(kept)} objects readable")
            step(f"{counts['pairs']} pairs, {counts['bytes'] / 1024**3:.1f} GiB written, {len(written)} final objects verified")
        except BaseException:
            ended = ("jsonpath={range .items[*]}{.metadata.name}{\"  \"}{.status.containerStatuses[*].restartCount}"
                     "{\"  \"}{.status.containerStatuses[*].lastState}{\"\\n\"}{end}")
            for cmd in (("get", "pods", "-o", "wide"), ("get", "pods", "-o", ended),
                        ("logs", "-l", "app.kubernetes.io/component=gateway", "--previous", "--tail=15", "--prefix"),
                        ("logs", "-l", "app.kubernetes.io/component=gateway", "--all-containers", "--tail=15", "--prefix")):
                r = subprocess.run(["kubectl", "-n", NS, *cmd], env=env, capture_output=True, text=True)
                print(r.stdout[-6000:], r.stderr[-1000:], flush=True)
            # Messages of the storage itself drown in the audit records.
            r = subprocess.run(["kubectl", "-n", NS, "logs", "-l", "app.kubernetes.io/name=cutie-storage", "--tail=-1",
                                "--prefix", "--timestamps", "--max-log-requests=30"], env=env, capture_output=True, text=True)
            print(*[line for line in r.stdout.splitlines() if '{"event"' not in line][-60:], r.stderr[-1000:], sep="\n", flush=True)
            raise
        finally:
            if args.keep:
                kept = Path(tempfile.gettempdir()) / f"{name}.kubeconfig"
                kept.write_text((work / "kubeconfig").read_text())
                kept.chmod(0o600)
                print(f"kept {name}, KUBECONFIG={kept}")
            else:
                # kind reports success even if no such cluster exists. Ask Docker.
                for _ in range(3):
                    r = subprocess.run([args.kind, "delete", "cluster", "--name", name], env=env, capture_output=True, text=True)
                    left = subprocess.run(["docker", "ps", "-aq", "--filter", f"label=io.x-k8s.kind.cluster={name}"],
                                          capture_output=True, text=True)
                    if left.returncode == 0 and not left.stdout.strip():
                        break
                    time.sleep(5)
                else:
                    print(f"could not delete cluster {name}: {r.stderr[-500:]}", flush=True)


if __name__ == "__main__":
    main()
