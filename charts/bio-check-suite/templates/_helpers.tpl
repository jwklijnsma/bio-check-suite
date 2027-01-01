{{- define "bio.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 50 | trimSuffix "-" }}
{{- end }}

{{- define "bio.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 50 | trimSuffix "-" }}
{{- else if contains (include "bio.name" .) .Release.Name }}
{{- .Release.Name | trunc 50 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name (include "bio.name" .) | trunc 50 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{- define "bio.selector" -}}
app.kubernetes.io/name: {{ include "bio.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "bio.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | quote }}
{{ include "bio.selector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "bio.serviceAccount" -}}
{{- default (include "bio.fullname" .) .Values.serviceAccount.name }}
{{- end }}

{{/* Cluster-wide names: two releases in different namespaces must not clash. */}}
{{- define "bio.clusterName" -}}
{{- printf "%s-%s" .Release.Namespace (include "bio.fullname" .) }}
{{- end }}

{{- define "bio.openshift" -}}
{{- if eq (toString .Values.openshift) "auto" }}
{{- if .Capabilities.APIVersions.Has "route.openshift.io/v1" }}true{{ end }}
{{- else if eq (toString .Values.openshift) "true" }}true{{ end }}
{{- end }}
