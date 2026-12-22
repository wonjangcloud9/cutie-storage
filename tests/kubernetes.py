"""Install the chart's cluster mode on a disposable kind cluster and let the HPA scale it.

Three worker nodes hold one shard role each. Real load through a NodePort makes
the HPA add gateways. The test then loses a shard and a gateway, waits for
scale-in and checks every byte written on the way. Needs docker, kind, kubectl
and helm. All nodes share one host, so this does not measure throughput or
independent failures."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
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

ROOT = Path(__file__).resolve().parents[1]
NS = "cutie"
ETCD = "gcr.io/etcd-development/etcd:v3.7.5"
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", default="cutie-storage:scale-test", help="local image, already built")
    parser.add_argument("--kind", default="kind")
    parser.add_argument("--helm", default="helm")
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
                  "nodes": [{"role": "control-plane", "extraPortMappings": [mapping]}] + [{"role": "worker"}] * 3}
        try:
            run(args.kind, "create", "cluster", "--name", name, "--wait", "120s", "--config", "-", stdin=json.dumps(config))
            run(args.kind, "load", "docker-image", args.image, "--name", name)
            step("kind cluster with three workers")

            openssl(work, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=Test CA",
                    "-keyout", "ca.key", "-out", "ca.pem", "-addext", "basicConstraints=critical,CA:true",
                    "-addext", "subjectKeyIdentifier=hash", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
            certificate(work, "etcd", f"DNS:*.etcd.{NS}.svc")
            certificate(work, "s3", f"IP:127.0.0.1,DNS:cutie-cutie-storage.{NS}.svc")
            for key in ("body.key", "nodes.key"):
                (work / key).write_bytes(os.urandom(32))
            (work / "profile.json").write_text(json.dumps(dict(
                certificate="/run/cutie/s3.pem", private_key="/run/cutie/s3.key", db_key_file="/run/cutie/body.key",
                users=[], protected_buckets=[], hybrid_only=False)))
            secret = secrets.token_hex(24)
            run("kubectl", "create", "namespace", NS)
            files = lambda *pairs: [f"--from-file={k}={work / v}" for k, v in pairs]
            kubectl("create", "secret", "generic", "cutie-etcd",
                    *files(("ca.crt", "ca.pem"), ("tls.crt", "etcd.pem"), ("tls.key", "etcd.key")))
            kubectl("create", "secret", "generic", "cutie-nodes", *files(("nodes.key", "nodes.key")))
            kubectl("create", "secret", "generic", "cutie-profile",
                    *files(*((f, f) for f in ("profile.json", "s3.pem", "s3.key", "body.key"))))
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
                "image": {"repository": repository, "tag": tag, "pullPolicy": "Never"},
                "auth": {"existingSecret": "cutie-admin"}, "securityProfile": {"existingSecret": "cutie-profile"},
                "cluster": {
                    "enabled": True, "nodeKeySecret": "cutie-nodes",
                    "etcd": {"existingSecret": "cutie-etcd",
                             "endpoints": [f"https://etcd-{i}.etcd.{NS}.svc:2379" for i in range(3)]},
                    "shards": {"persistence": {"size": "5Gi"}, "resources": {"requests": {"cpu": "50m", "memory": "64Mi"}}},
                    "maintenance": {"repairSeconds": 30, "collectSeconds": 10},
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
            step("chart installed, one shard role per node")

            def connect():
                # Each client opens its own connection, so kube-proxy spreads them.
                return boto3.client(
                    "s3", endpoint_url=f"https://127.0.0.1:{port}", verify=str(work / "ca.pem"), region_name="us-east-1",
                    aws_access_key_id="test", aws_secret_access_key=secret,
                    config=Config(signature_version="s3v4", read_timeout=60, s3={"addressing_style": "path"},
                                  retries={"total_max_attempts": 4, "mode": "standard"}))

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

            assert ready() == 2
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
            step(f"{counts['pairs']} pairs, {counts['bytes'] / 1024**3:.1f} GiB written, {len(written)} final objects verified")
        except BaseException:
            for cmd in (("get", "pods", "-o", "wide"), ("logs", "-l", "app.kubernetes.io/component=gateway", "--all-containers", "--tail=15", "--prefix")):
                r = subprocess.run(["kubectl", "-n", NS, *cmd], env=env, capture_output=True, text=True)
                print(r.stdout[-6000:], r.stderr[-1000:], flush=True)
            raise
        finally:
            if args.keep:
                kept = Path(tempfile.gettempdir()) / f"{name}.kubeconfig"
                kept.write_text((work / "kubeconfig").read_text())
                kept.chmod(0o600)
                print(f"kept {name}, KUBECONFIG={kept}")
            else:
                subprocess.run([args.kind, "delete", "cluster", "--name", name], env=env, capture_output=True)


if __name__ == "__main__":
    main()
