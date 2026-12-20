{{/* Node ids are the pod names: at most 32 of a-z 0-9 - (28 + "-63"). */}}
{{- define "cs.name" -}}
{{- .Release.Name | trunc 28 | trimSuffix "-" -}}
{{- end -}}

{{- define "cs.labels" -}}
app.kubernetes.io/name: commscraft-server
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "cs.selector" -}}
app.kubernetes.io/name: commscraft-server
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "cs.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag }}
{{- end -}}
{{- end -}}
