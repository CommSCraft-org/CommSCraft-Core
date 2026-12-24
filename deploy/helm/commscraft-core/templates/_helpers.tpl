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

{{/* The TURN port of relay slot j from base (the relay addresses are the next portsPerNode). */}}
{{- define "cs.relayPort" -}}
{{- add (int .base) (mul (int .j) (add (int .root.Values.relay.portsPerNode) 1)) -}}
{{- end -}}

{{/* [relay] as TOML: the pods <prefix>-0 … <prefix>-(count-1) from base, their ports by --node. */}}
{{- define "cs.relayConfig" -}}
{{- $base := int .base }}{{ $per := int .root.Values.relay.portsPerNode -}}
[relay]
secret_file = "/etc/commscraft-core/relay/relay.key"
address_env = "HOST_IP"
bind = "0.0.0.0"
udp_port = {{ $base }}
ports = [{{ add $base 1 }}, {{ add $base $per }}]
deny = [{{- range $j, $d := .root.Values.relay.deny }}{{ if $j }}, {{ end }}"{{ $d }}"{{ end }}]
{{ .root.Values.relay.settings }}
{{- range $j := until (int .count) }}
{{- $p := int (include "cs.relayPort" (dict "root" $.root "base" $base "j" $j)) }}
[[relay.nodes]]
id = "{{ $.prefix }}-{{ $j }}"
udp_port = {{ $p }}
ports = [{{ add $p 1 }}, {{ add $p $per }}]
{{- end }}
{{- end -}}

{{/* NodePort Services of the relays <prefix>-0 …: UDP from the TURN port (from = 0) or only
     the relay addresses (from = 1), on the IP of the Kubernetes node that runs the pod. */}}
{{- define "cs.relayServices" -}}
{{- $per := int .root.Values.relay.portsPerNode }}
{{- range $j := until (int .count) }}
{{- $p := int (include "cs.relayPort" (dict "root" $.root "base" $.base "j" $j)) }}
---
# Relay of {{ $.prefix }}-{{ $j }}: relay addresses {{ add $p 1 }} … {{ add $p $per }}, {{ if $.from }}TURN port {{ $p }} not published{{ else }}TURN on {{ $p }}{{ end }} (UDP),
# on the IP of the Kubernetes node that runs the pod.
apiVersion: v1
kind: Service
metadata:
  name: {{ $.name }}-{{ $j }}
  labels: {{- include "cs.labels" $.root | nindent 4 }}
spec:
  type: NodePort
  externalTrafficPolicy: Local
  selector:
    statefulset.kubernetes.io/pod-name: {{ $.prefix }}-{{ $j }}
  ports:
    {{- range $k := untilStep (int $.from) (int (add $per 1)) 1 }}
    - {name: u{{ add $p $k }}, protocol: UDP, port: {{ add $p $k }}, targetPort: {{ add $p $k }}, nodePort: {{ add $p $k }}}
    {{- end }}
{{- end }}
{{- end -}}

{{/* Pod hardening shared by front ends and media nodes (restricted-v2, SRV-SR-48). */}}
{{- define "cs.podSecurity" -}}
runAsNonRoot: true
seccompProfile:
  type: RuntimeDefault
{{- with .Values.podSecurityContext }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{- define "cs.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end -}}

{{/* HTTPS probes (the kubelet does not check the certificate); the answers say only live or
     ready. Not ready while starting or draining. */}}
{{- define "cs.probes" -}}
startupProbe:
  httpGet: {path: /livez, port: health, scheme: HTTPS}
  periodSeconds: 2
  failureThreshold: 60
livenessProbe:
  httpGet: {path: /livez, port: health, scheme: HTTPS}
  periodSeconds: 10
  failureThreshold: 3
readinessProbe:
  httpGet: {path: /readyz, port: health, scheme: HTTPS}
  periodSeconds: 5
  failureThreshold: 1
{{- end -}}

{{/* Spread over Kubernetes nodes and zones: selector (a define name) and whenUnsatisfiable. */}}
{{- define "cs.spread" -}}
- maxSkew: 1
  topologyKey: kubernetes.io/hostname
  whenUnsatisfiable: {{ .when }}
  labelSelector:
    matchLabels: {{- include .selector .root | nindent 6 }}
- maxSkew: 1
  topologyKey: topology.kubernetes.io/zone
  whenUnsatisfiable: ScheduleAnyway
  labelSelector:
    matchLabels: {{- include .selector .root | nindent 6 }}
{{- end -}}

{{/* SRV-SR-48: DNS (CoreDNS) as egress rule. */}}
{{- define "cs.dnsEgress" -}}
- to:
    - namespaceSelector: {{- toYaml .Values.networkPolicy.egress.dns.namespaceSelector | nindent 8 }}
      podSelector: {{- toYaml .Values.networkPolicy.egress.dns.podSelector | nindent 8 }}
  ports:
    - {port: 53, protocol: UDP}
    - {port: 53, protocol: TCP}
{{- end -}}
