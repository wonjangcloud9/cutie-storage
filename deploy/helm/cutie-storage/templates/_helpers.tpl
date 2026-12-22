{{- define "cutie.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "cutie.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "cutie.selectorLabels" -}}
app.kubernetes.io/name: {{ include "cutie.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "cutie.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "cutie.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "cutie.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "cutie.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "cutie.authSecret" -}}
{{- default (printf "%s-auth" (include "cutie.fullname" .)) .Values.auth.existingSecret -}}
{{- end -}}

{{- define "cutie.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}
{{- end -}}

{{/* Refuse configurations the server would reject or that lose data. */}}
{{- define "cutie.validate" -}}
{{- if ne (int .Values.replicaCount) 1 -}}
{{- fail "replicaCount must be 1: the default engine supports one server per data directory. Use cluster.enabled for more gateways" -}}
{{- end -}}
{{- if .Values.cluster.enabled -}}
{{- include "cutie.validateCluster" . -}}
{{- end -}}
{{- if and (not .Values.securityProfile.existingSecret) (not .Values.insecureHttp) -}}
{{- fail "set securityProfile.existingSecret for TLS, or insecureHttp=true to accept plain HTTP and an unencrypted database" -}}
{{- end -}}
{{- if and .Values.securityProfile.existingSecret .Values.insecureHttp -}}
{{- fail "insecureHttp must be false when securityProfile.existingSecret is set" -}}
{{- end -}}
{{- if and (not .Values.auth.existingSecret) .Values.auth.secretKey (lt (len .Values.auth.secretKey) 24) -}}
{{- fail "auth.secretKey needs at least 24 characters" -}}
{{- end -}}
{{- end -}}
