{{- define "cutie.validateCluster" -}}
{{- $c := .Values.cluster -}}
{{- $n := len $c.etcd.endpoints -}}
{{- if or (lt $n 3) (gt $n 7) -}}
{{- fail "cluster.etcd.endpoints needs 3 to 7 URLs" -}}
{{- end -}}
{{- range $c.etcd.endpoints -}}
{{- if not (hasPrefix "https://" .) -}}
{{- fail "cluster.etcd.endpoints must use https" -}}
{{- end -}}
{{- end -}}
{{- if or (not $c.etcd.existingSecret) (not $c.nodeKeySecret) (not .Values.securityProfile.existingSecret) (not .Values.auth.existingSecret) -}}
{{- fail "cluster mode needs auth.existingSecret, securityProfile.existingSecret, cluster.etcd.existingSecret and cluster.nodeKeySecret" -}}
{{- end -}}
{{- if or (lt (int $c.shards.perRole) 1) (gt (int $c.shards.perRole) 4) -}}
{{- fail "cluster.shards.perRole must be 1 to 4" -}}
{{- end -}}
{{- if and $c.shards.growTo (or (le (int $c.shards.growTo) (int $c.shards.perRole)) (gt (int $c.shards.growTo) 4)) -}}
{{- fail "cluster.shards.growTo must be above perRole and at most 4" -}}
{{- end -}}
{{- if not (has $c.shards.antiAffinity (list "required" "preferred")) -}}
{{- fail "cluster.shards.antiAffinity must be required or preferred" -}}
{{- end -}}
{{- if not (has $c.shards.zoneSpread (list "required" "preferred")) -}}
{{- fail "cluster.shards.zoneSpread must be required or preferred" -}}
{{- end -}}
{{- with $c.gateway.autoscaling -}}
{{- if and .enabled (or (lt (int .minReplicas) 1) (lt (int .maxReplicas) (int .minReplicas))) -}}
{{- fail "cluster.gateway.autoscaling needs 1 <= minReplicas <= maxReplicas" -}}
{{- end -}}
{{- end -}}
{{- if gt (len (include "cutie.fullname" .)) 45 -}}
{{- fail "cluster mode needs a release fullname of at most 45 characters" -}}
{{- end -}}
{{- end -}}

{{/* Shard addresses of the first `count` pods of each role: (list root count) */}}
{{- define "cutie.shardNodes" -}}
{{- $count := int (index . 1) -}}
{{- with index . 0 -}}
{{- $release := .Release -}}
{{- $name := printf "%s-shard" (include "cutie.fullname" .) -}}
{{- $pools := list -}}
{{- range $role := until 3 -}}
{{- $pool := list -}}
{{- range $step := until $count -}}
{{- $pool = append $pool (printf "%s-%d.%s.%s.svc:9400" $name (int (add $role (mul 3 $step))) $name $release.Namespace) -}}
{{- end -}}
{{- $pools = append $pools $pool -}}
{{- end -}}
{{- toJson $pools -}}
{{- end -}}
{{- end -}}

{{/* The shard pods to come, for the pods that follow the change. */}}
{{- define "cutie.growEnv" -}}
{{- with .Values.cluster.shards.growTo -}}
- name: CUTIE_NEXT_STRIPE_NODES
  value: {{ include "cutie.shardNodes" (list $ .) | quote }}
{{- end }}
{{- end -}}

{{/* Environment that every process opening the cluster must share. */}}
{{- define "cutie.clusterEnv" -}}
- name: CUTIE_ENGINE
  value: stripe-v1
- name: CUTIE_DATA
  value: /data
- name: CUTIE_SECURITY_FILE
  value: /run/cutie/profile.json
- name: CUTIE_NODE_KEY_FILE
  value: /run/cutie-node/nodes.key
- name: CUTIE_STRIPE_NODES
  value: {{ include "cutie.shardNodes" (list . .Values.cluster.shards.perRole) | quote }}
- name: CUTIE_ETCD_ENDPOINTS
  value: {{ toJson .Values.cluster.etcd.endpoints | quote }}
- name: CUTIE_ETCD_NAMESPACE
  value: {{ .Values.cluster.etcd.namespace | quote }}
- name: CUTIE_ETCD_CA
  value: /run/cutie-etcd/ca.crt
- name: CUTIE_ETCD_CERT
  value: /run/cutie-etcd/tls.crt
- name: CUTIE_ETCD_KEY
  value: /run/cutie-etcd/tls.key
{{- end -}}

{{- define "cutie.clusterMounts" -}}
- name: scratch
  mountPath: /data
- name: profile
  mountPath: /run/cutie
  readOnly: true
- name: etcd
  mountPath: /run/cutie-etcd
  readOnly: true
# The server refuses symbolic links for this key. A subPath mount is a file.
- name: node-key
  mountPath: /run/cutie-node/nodes.key
  subPath: nodes.key
  readOnly: true
{{- end -}}

{{- define "cutie.clusterVolumes" -}}
- name: scratch
  emptyDir:
    sizeLimit: {{ .Values.cluster.gateway.scratchSize }}
- name: profile
  secret:
    secretName: {{ .Values.securityProfile.existingSecret }}
    defaultMode: 0440
- name: etcd
  secret:
    secretName: {{ .Values.cluster.etcd.existingSecret }}
    defaultMode: 0440
- name: node-key
  secret:
    secretName: {{ .Values.cluster.nodeKeySecret }}
    defaultMode: 0440
{{- end -}}

{{- define "cutie.podSecurity" -}}
runAsNonRoot: true
runAsUser: 10001
runAsGroup: 10001
fsGroup: 10001
fsGroupChangePolicy: OnRootMismatch
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "cutie.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end -}}

{{/* Pod template of a gateway. Call with dict "root" . "component" NAME. */}}
{{- define "cutie.gatewayPod" -}}
{{- $root := .root -}}
{{- $c := $root.Values.cluster -}}
{{- $serving := eq .component "gateway" -}}
metadata:
  labels:
    {{- include "cutie.selectorLabels" $root | nindent 4 }}
    app.kubernetes.io/component: {{ .component }}
    {{- with $root.Values.podLabels }}
    {{- toYaml . | nindent 4 }}
    {{- end }}
  {{- with $root.Values.podAnnotations }}
  annotations:
    {{- toYaml . | nindent 4 }}
  {{- end }}
spec:
  serviceAccountName: {{ include "cutie.serviceAccountName" $root }}
  automountServiceAccountToken: false
  {{- with $root.Values.imagePullSecrets }}
  imagePullSecrets:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  terminationGracePeriodSeconds: {{ add $c.gateway.preStopSeconds $c.gateway.drainSeconds 15 }}
  securityContext:
    {{- include "cutie.podSecurity" $root | nindent 4 }}
  {{- if $serving }}
  topologySpreadConstraints:
    {{- range list "topology.kubernetes.io/zone" "kubernetes.io/hostname" }}
    - maxSkew: 1
      topologyKey: {{ . }}
      whenUnsatisfiable: ScheduleAnyway
      labelSelector:
        matchLabels:
          {{- include "cutie.selectorLabels" $root | nindent 10 }}
          app.kubernetes.io/component: gateway
    {{- end }}
  {{- end }}
  initContainers:
    # The directory only holds the cluster marker and temporary uploads. It
    # survives a sandbox restart, after which this step has nothing to do.
    - name: join
      image: {{ include "cutie.image" $root | quote }}
      imagePullPolicy: {{ $root.Values.image.pullPolicy }}
      command: ["/bin/sh", "-c", "test -e /data/stripe-v1 || exec cutie-storage --join-stripes"]
      securityContext:
        {{- include "cutie.containerSecurity" $root | nindent 8 }}
      env:
        {{- include "cutie.clusterEnv" $root | nindent 8 }}
        {{- with include "cutie.growEnv" $root }}
        {{- . | nindent 8 }}
        {{- end }}
        {{- if $c.garbageCollection }}
        - name: CUTIE_STRIPE_GC_SECONDS
          value: "0"
        {{- end }}
      volumeMounts:
        {{- include "cutie.clusterMounts" $root | nindent 8 }}
  containers:
    - name: cutie-storage
      image: {{ include "cutie.image" $root | quote }}
      imagePullPolicy: {{ $root.Values.image.pullPolicy }}
      securityContext:
        {{- include "cutie.containerSecurity" $root | nindent 8 }}
      ports:
        - name: s3
          containerPort: 9000
          protocol: TCP
      envFrom:
        - secretRef:
            name: {{ include "cutie.authSecret" $root }}
      env:
        {{- include "cutie.clusterEnv" $root | nindent 8 }}
        {{- with include "cutie.growEnv" $root }}
        {{- . | nindent 8 }}
        {{- end }}
        - name: CUTIE_BIND
          value: "0.0.0.0:9000"
        - name: CUTIE_PUT_MIB
          value: {{ $c.gateway.putMiB | quote }}
        - name: CUTIE_PART_MIB
          value: {{ $c.gateway.partMiB | quote }}
        - name: CUTIE_STRIPE_PIPELINE
          value: {{ $c.gateway.pipeline | quote }}
        - name: CUTIE_DRAIN_SECONDS
          value: {{ $c.gateway.drainSeconds | quote }}
        {{- if $c.gateway.sharedSessions }}
        - name: CUTIE_STRIPE_STS
          value: "1"
        {{- end }}
        {{- if $c.garbageCollection }}
        - name: CUTIE_STRIPE_GC_SECONDS
          value: {{ ternary 0 $c.maintenance.collectSeconds $serving | quote }}
        {{- end }}
        {{- if not $serving }}
        - name: CUTIE_STRIPE_REPAIR_SECONDS
          value: {{ $c.maintenance.repairSeconds | quote }}
        {{- end }}
        {{- with $root.Values.s3Domain }}
        - name: CUTIE_S3_DOMAIN
          value: {{ . | quote }}
        {{- end }}
        {{- range $name, $value := dict "CUTIE_CONNECTIONS" $root.Values.connections.total "CUTIE_CONNECTIONS_PER_ADDRESS" $root.Values.connections.perAddress "CUTIE_IDLE_SECONDS" $root.Values.connections.idleSeconds "CUTIE_CONNECTION_SECONDS" $root.Values.connections.maxAgeSeconds "CUTIE_QUEUE_MS" $root.Values.connections.queueMs }}
        {{- if ne (toString $value) "" }}
        - name: {{ $name }}
          value: {{ $value | quote }}
        {{- end }}
        {{- end }}
        {{- with $root.Values.extraEnv }}
        {{- toYaml . | nindent 8 }}
        {{- end }}
      # Keep serving while endpoints and load balancers drop this pod.
      lifecycle:
        preStop:
          exec:
            command: ["sleep", {{ $c.gateway.preStopSeconds | quote }}]
      {{- $probe := dict "path" "/_health" "port" "s3" "scheme" "HTTPS" }}
      {{- if $root.Values.s3Domain }}
      {{- $_ := set $probe "httpHeaders" (list (dict "name" "Host" "value" $root.Values.s3Domain)) }}
      {{- end }}
      startupProbe:
        httpGet:
          {{- toYaml $probe | nindent 10 }}
        {{- toYaml $root.Values.probes.startup | nindent 8 }}
      livenessProbe:
        httpGet:
          {{- toYaml $probe | nindent 10 }}
        {{- toYaml $root.Values.probes.liveness | nindent 8 }}
      # Unready without a metadata quorum. Liveness stays up: a restart would
      # not bring etcd back.
      readinessProbe:
        httpGet:
          {{- toYaml (merge (dict "path" "/_ready") $probe) | nindent 10 }}
        {{- toYaml $root.Values.probes.readiness | nindent 8 }}
      resources:
        {{- toYaml (ternary $c.gateway.resources $c.maintenance.resources $serving) | nindent 8 }}
      volumeMounts:
        {{- include "cutie.clusterMounts" $root | nindent 8 }}
        {{- with $root.Values.extraVolumeMounts }}
        {{- toYaml . | nindent 8 }}
        {{- end }}
  volumes:
    {{- include "cutie.clusterVolumes" $root | nindent 4 }}
    {{- with $root.Values.extraVolumes }}
    {{- toYaml . | nindent 4 }}
    {{- end }}
  {{- with $root.Values.nodeSelector }}
  nodeSelector:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  {{- with $root.Values.affinity }}
  affinity:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  # Kubernetes waits five minutes by default before it replaces the pods of a
  # lost node. These keep nothing there, so another node can take over early.
  tolerations:
    {{- range list "not-ready" "unreachable" }}
    - key: node.kubernetes.io/{{ . }}
      operator: Exists
      effect: NoExecute
      tolerationSeconds: {{ $c.gateway.replaceAfterSeconds }}
    {{- end }}
    {{- with $root.Values.tolerations }}
    {{- toYaml . | nindent 4 }}
    {{- end }}
{{- end -}}
