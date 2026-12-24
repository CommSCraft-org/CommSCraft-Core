{{/* Node ids are the pod names: at most 32 of a-z 0-9 - (28 + "-63"). */}}
{{- define "cs.name" -}}
{{- .Release.Name | trunc 28 | trimSuffix "-" -}}
{{- end -}}

{{- define "cs.labels" -}}
app.kubernetes.io/name: commscraft-core
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "cs.selector" -}}
app.kubernetes.io/name: commscraft-core
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "cs.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag }}
{{- end -}}
{{- end -}}

{{/* Media nodes: their pod names (<name>-media-0 … -63) stay within 32 characters too. */}}
{{- define "cs.media" -}}
{{- .Release.Name | trunc 22 | trimSuffix "-" -}}-media
{{- end -}}

{{- define "cs.mediaSelector" -}}
app.kubernetes.io/name: commscraft-core-media
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}


{{/* Relay ports of pod slot i (front ends 0 … n-1, then the media nodes): TURN, first, last. */}}
{{- define "cs.relayPort" -}}
{{- add (int .root.Values.relay.nodePortBase) (mul .slot (add (int .root.Values.relay.portsPerNode) 1)) -}}
{{- end -}}

{{/* How many pods take relay ports. */}}
{{- define "cs.slots" -}}
{{- add (len .Values.nodes) (ternary (int .Values.mediaNodes.replicas) 0 .Values.mediaNodes.enabled) -}}
{{- end -}}

{{/* SRV-SR-37: the node identity volume (one key per pod, or the shared secret). */}}
{{- define "cs.clusterTls" -}}
- name: cluster-tls
  {{- if eq .Values.cluster.identity "csi" }}
  # SRV-SR-37: a key of this pod only, made on its Kubernetes node and kept in memory;
  # the certificate names the pod (the node id) for server and client use.
  csi:
    driver: csi.cert-manager.io
    readOnly: true
    volumeAttributes:
      csi.cert-manager.io/issuer-name: {{ .Values.cluster.csi.issuerName | quote }}
      csi.cert-manager.io/issuer-kind: {{ .Values.cluster.csi.issuerKind | quote }}
      csi.cert-manager.io/issuer-group: {{ .Values.cluster.csi.issuerGroup | quote }}
      csi.cert-manager.io/common-name: "${POD_NAME}"
      csi.cert-manager.io/dns-names: "${POD_NAME}"
      csi.cert-manager.io/key-algorithm: ECDSA
      csi.cert-manager.io/key-size: "384"
      csi.cert-manager.io/key-encoding: PKCS8
      csi.cert-manager.io/key-usages: "digital signature,server auth,client auth"
      csi.cert-manager.io/duration: {{ .Values.cluster.csi.duration | quote }}
      csi.cert-manager.io/renew-before: {{ .Values.cluster.csi.renewBefore | quote }}
      {{- with .Values.podSecurityContext.runAsGroup }}
      csi.cert-manager.io/fs-group: {{ . | quote }}
      {{- end }}
  {{- else }}
  secret: {secretName: {{ .Values.secrets.clusterTls }}, defaultMode: 0440}
  {{- end }}
{{- end -}}

{{/* SRV-SR-48: media (UDP) to any client address, never into the denied networks. */}}
{{- define "cs.mediaEgress" -}}
{{- $deny := concat (list) .Values.relay.deny .Values.networkPolicy.egress.mediaDeny | uniq -}}
- to:
    - ipBlock:
        cidr: 0.0.0.0/0
        {{- $v4 := list }}{{- range $deny }}{{ if not (contains ":" .) }}{{ $v4 = append $v4 . }}{{ end }}{{ end }}
        {{- with $v4 }}
        except: {{- range . }}
          - {{ . | quote }}{{ end }}
        {{- end }}
    - ipBlock:
        cidr: ::/0
        {{- $v6 := list }}{{- range $deny }}{{ if contains ":" . }}{{ $v6 = append $v6 . }}{{ end }}{{ end }}
        {{- with $v6 }}
        except: {{- range . }}
          - {{ . | quote }}{{ end }}
        {{- end }}
  ports:
    - {protocol: UDP}
{{- end -}}

{{/* [[cluster.nodes]] (the front ends) as TOML lines, indented for the ConfigMaps. */}}
{{- define "cs.nodeList" -}}
{{- $name := include "cs.name" . }}
{{- range $i, $n := .Values.nodes }}
[[cluster.nodes]]
id = "{{ $name }}-{{ $i }}"
address = "{{ $name }}-{{ $i }}.{{ $name }}-cluster.{{ $.Release.Namespace }}.svc:{{ $.Values.cluster.port }}"
sip = "{{ $n.sip }}:5061"
{{- end }}
{{- end -}}

{{/* [[cluster.media]] (the media nodes) as TOML lines. */}}
{{- define "cs.mediaList" -}}
{{- $media := include "cs.media" . }}
{{- range $j := until (int .Values.mediaNodes.replicas) }}
[[cluster.media]]
id = "{{ $media }}-{{ $j }}"
address = "{{ $media }}-{{ $j }}.{{ $media }}.{{ $.Release.Namespace }}.svc:{{ $.Values.cluster.port }}"
{{- end }}
{{- end -}}
