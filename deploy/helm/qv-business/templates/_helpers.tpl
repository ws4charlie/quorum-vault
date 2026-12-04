{{- define "qv.name" -}}{{ default "qv" .Values.nameOverride }}{{- end -}}

{{/* qv.fullname: <release>-<component> */}}
{{- define "qv.fullname" -}}{{ printf "%s-%s" .ctx.Release.Name .c | trunc 63 | trimSuffix "-" }}{{- end -}}

{{- define "qv.labels" -}}
app.kubernetes.io/name: {{ include "qv.name" .ctx }}
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/component: {{ .c }}
app.kubernetes.io/part-of: quorum-vault
quorumvault.io/zone: business
app.kubernetes.io/managed-by: {{ .ctx.Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .ctx.Chart.Name .ctx.Chart.Version }}
{{- end -}}

{{- define "qv.selector" -}}
app.kubernetes.io/name: {{ include "qv.name" .ctx }}
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/component: {{ .c }}
{{- end -}}

{{/* The image reference: repository@digest, or repository:tag when only a tag is given (kind). A digest wins. */}}
{{- define "qv.image" -}}
{{- $i := index .ctx.Values.images .k -}}
{{- if $i.digest -}}
{{- if regexMatch "^sha256:0+$" $i.digest -}}{{ fail (printf "images.%s.digest is the all-zero placeholder: set the real digest" .k) }}{{- end -}}
{{ $i.repository }}@{{ $i.digest }}
{{- else if $i.tag -}}{{ $i.repository }}:{{ $i.tag }}
{{- else -}}{{ fail (printf "images.%s needs a digest (or, outside production, a tag)" .k) }}{{- end -}}
{{- end -}}

{{/* A database URL for a service's own role. The certificate is the credential: no password. The files are the service's TLS identity. */}}
{{- define "qv.dsn" -}}
{{- $d := .ctx.Values.database -}}
postgres://{{ .role }}@{{ $d.host }}:{{ $d.port }}/{{ $d.name }}?sslmode={{ $d.sslmode }}&sslrootcert={{ .dir }}/ca.crt&sslcert={{ .dir }}/tls.crt&sslkey={{ .dir }}/tls.key
{{- end -}}

{{/* The approval page's origin (scheme://host), the one value the page's Ingress and the core's -approval-origins both come from. It must differ from the core's: the page is
     served from its own origin so that a script of the API's origin can never run as the page (and the passkey is bound to the page's origin). */}}
{{- define "qv.approvalOrigin" -}}
{{- $a := .Values.approval -}}
{{- $h := required "approval.ingress.host is required when approval.enabled" $a.ingress.host -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$" $h) }}{{ fail (printf "approval.ingress.host %q must be a bare lowercase host name: no scheme, port, path, trailing dot or upper case (the core refuses any other origin at start)" $h) }}{{ end -}}
{{- include "qv.checkOrigin" (dict "o" (printf "https://%s" $h) "env" "" "key" "approval.ingress.host origin") | trim -}}
{{- if not .Values.ingress.public.enabled }}{{ fail "approval.enabled needs ingress.public.enabled: the page calls the core's public origin" }}{{ end -}}
{{- if eq (lower $h) (lower .Values.ingress.public.host) }}{{ fail (printf "approval.ingress.host %q is the core's public host: the approval page must be a different origin" $h) }}{{ end -}}
{{- if and .Values.ingress.passthrough.enabled (eq (lower $h) (lower .Values.ingress.passthrough.host)) }}{{ fail (printf "approval.ingress.host %q is the core's passthrough host: the approval page must be a different origin" $h) }}{{ end -}}
https://{{ $h }}
{{- end -}}

{{/* Where the console's approval_url points: the approval page's origin. The page's own Ingress host when approval.enabled, else console.approvalOrigin (a page run somewhere
     else, e.g. a developer's). The console needs one of them, so the chart refuses to render without. */}}
{{- define "qv.approvalPageOrigin" -}}
{{- if .Values.console.approvalOrigin -}}
{{- .Values.console.approvalOrigin -}}
{{- else if .Values.approval.enabled -}}
{{- include "qv.approvalOrigin" . -}}
{{- else -}}
{{- fail "console.enabled needs the approval page's origin: set approval.enabled=true (its ingress host is used) or console.approvalOrigin" -}}
{{- end -}}
{{- end -}}

{{/* Fails unless .o is an exact approval-page origin (the rule of internal/weborigin, which the core applies at start): lowercase scheme://host[:port], no path, query, fragment, userinfo,
     wildcard, trailing dot, leading-zero, out-of-range or default port; http only on localhost, 127.0.0.1 or [::1] and only with .env dev or test. .key names the value in the message. */}}
{{- define "qv.checkOrigin" -}}
{{- $o := .o -}}{{- $env := .env -}}{{- $key := .key -}}
{{- $https := regexMatch "^https://[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[1-9][0-9]{0,4})?$" $o -}}
{{- $http := regexMatch "^http://(localhost|127\\.0\\.0\\.1|\\[::1\\])(:[1-9][0-9]{0,4})?$" $o -}}
{{- if not (or $https $http) }}{{ fail (printf "%s %q must be exactly scheme://host[:port], lowercase, with no path, query, fragment, userinfo, wildcard, trailing dot or leading-zero port; http only on localhost, 127.0.0.1 or [::1]" $key $o) }}{{ end -}}
{{- $port := regexFind ":[0-9]+$" (trimPrefix "http://" (trimPrefix "https://" $o)) -}}
{{- if $port -}}
{{- $n := int (trimPrefix ":" $port) -}}
{{- if or (gt $n 65535) (and $https (eq $n 443)) (and $http (eq $n 80)) }}{{ fail (printf "%s %q: the port is out of range or the scheme's default (write the origin without it)" $key $o) }}{{ end -}}
{{- end -}}
{{- if and $http (not (has $env (list "dev" "test"))) }}{{ fail (printf "%s %q is http: allowed only with core.env dev or test (production uses https)" $key $o) }}{{ end -}}
{{- end -}}

{{/* The origins the core's QV_APPROVAL_ORIGINS lists (the browser origins that may call the approval routes): the approval page's own origin when approval.enabled, then
     console.approvalPageOrigins when the console is on (a page run somewhere else, e.g. http://localhost:8090 on a developer's machine), without duplicates. Each entry is an
     exact origin as the browser writes it (internal/weborigin.Check): lowercase scheme://host[:port], no path, query, fragment, userinfo, wildcard, trailing dot or default port.
     http only for localhost, 127.0.0.1 or [::1], and only when core.env is dev or test (the core refuses it at start otherwise). */}}
{{- define "qv.approvalOrigins" -}}
{{- $env := default "" .Values.core.env -}}
{{- $list := list -}}
{{- if .Values.approval.enabled }}{{ $list = append $list (include "qv.approvalOrigin" .) }}{{ end -}}
{{- if .Values.console.enabled -}}
{{- range $o := (default (list) .Values.console.approvalPageOrigins) -}}
{{- $o = toString $o -}}
{{- include "qv.checkOrigin" (dict "o" $o "env" $env "key" "console.approvalPageOrigins entry") | trim -}}
{{- $pub := printf "https://%s" (lower $.Values.ingress.public.host) -}}
{{- if or (eq $o $pub) (and $.Values.ingress.passthrough.enabled (eq $o (printf "https://%s" (lower $.Values.ingress.passthrough.host)))) }}{{ fail (printf "console.approvalPageOrigins entry %q is the core's own origin: an approval page must be a different origin than the API" $o) }}{{ end -}}
{{- if not (has $o $list) }}{{ $list = append $list $o }}{{ end -}}
{{- end -}}
{{- end -}}
{{- join "," $list -}}
{{- end -}}

{{- define "qv.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: {{ .Values.runAsUser }}
runAsGroup: {{ .Values.runAsUser }}
fsGroup: {{ .Values.runAsUser }}
fsGroupChangePolicy: OnRootMismatch
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "qv.containerSecurityContext" -}}
runAsNonRoot: true
runAsUser: {{ .Values.runAsUser }}
runAsGroup: {{ .Values.runAsUser }}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
privileged: false
capabilities:
  drop: ["ALL"]
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{/* A Secret volume with group-readable files (mode 0440 = 288 decimal; fsGroup makes them readable by the image uid; the key is not world readable). With `trust` (the name of a trust-bundle ConfigMap of qv-certs, `qv-trust-<zone>-<hash>`) the CA file of the directory is that bundle and not the `ca.crt` cert-manager put in the Secret; the Secret contributes only tls.crt and tls.key. */}}
{{- define "qv.secretVolume" -}}
- name: {{ .name }}
{{- if .trust }}
  projected:
    defaultMode: 288
    sources:
      - secret:
          name: {{ .secret }}
          items: [{ key: tls.crt, path: tls.crt }, { key: tls.key, path: tls.key }]
      - configMap:
          name: {{ .trust }}
          items: [{ key: ca.crt, path: ca.crt }]
{{- else }}
  secret:
    secretName: {{ .secret }}
    defaultMode: 288
{{- end }}
{{- end -}}

{{/* The TLS identity of a service, as the three environment variables the binaries read (deploy/images/README.md). */}}
{{- define "qv.tlsEnv" -}}
QV_TLS_CERT: {{ .dir }}/tls.crt
QV_TLS_KEY: {{ .dir }}/tls.key
QV_TLS_CA: {{ .dir }}/ca.crt
QV_TLS_RELOAD: {{ .ctx.Values.tls.reload | quote }}
{{- end -}}

{{/* Probes: mode health (the default: the service's own health listener, plain http, /readyz for startup and readiness, /livez for liveness; PR #97), tcp (a named port or number) or none. */}}
{{- define "qv.probes" -}}
{{- $p := .probes -}}
{{- if eq $p.mode "tcp" }}
startupProbe: { tcpSocket: { port: {{ .tcpPort }} }, periodSeconds: 5, failureThreshold: 30 }
readinessProbe: { tcpSocket: { port: {{ .tcpPort }} }, periodSeconds: 10, failureThreshold: 3 }
livenessProbe: { tcpSocket: { port: {{ .tcpPort }} }, periodSeconds: 20, failureThreshold: 3 }
{{- else if eq $p.mode "health" }}
startupProbe: { httpGet: { path: /readyz, port: {{ int $p.healthPort }} }, periodSeconds: 5, failureThreshold: 30 }
readinessProbe: { httpGet: { path: /readyz, port: {{ int $p.healthPort }} }, periodSeconds: 10, failureThreshold: 3 }
livenessProbe: { httpGet: { path: /livez, port: {{ int $p.healthPort }} }, periodSeconds: 20, failureThreshold: 3 }
{{- end -}}
{{- end -}}

{{/* The environment that turns the health listener on (QV_HEALTH_LISTEN), only in mode health. */}}
{{- define "qv.healthEnv" -}}
{{- if eq .mode "health" }}
QV_HEALTH_LISTEN: {{ printf "0.0.0.0:%d" (int .healthPort) | quote }}
{{- end }}
{{- end -}}

{{/* The custody config is one existing Secret (custody.existingSecret), mounted whole. The chart renders no custody config. */}}
{{- define "qv.custodyVolume" -}}
- name: custody
  secret:
    secretName: {{ required "custody.existingSecret is required: the Secret that holds the whole custody config" .ctx.Values.custody.existingSecret }}
    defaultMode: 288
{{- end -}}

{{- define "qv.spread" -}}
{{- if .ctx.Values.topologySpread.enabled }}
topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: kubernetes.io/hostname
    whenUnsatisfiable: ScheduleAnyway
    labelSelector:
      matchLabels:
        {{- include "qv.selector" . | nindent 8 }}
{{- end }}
{{- end -}}

{{- define "qv.pullSecrets" -}}
{{- with .Values.imagePullSecrets }}
imagePullSecrets: {{ toJson . }}
{{- end }}
{{- end -}}

{{/* ConfigMap name: release-qualified component (cut to 52) + "-" + a hash of the content (10), so the hash is never cut off, so a change of content is a new object and a new pod template. */}}
{{- define "qv.cmName" -}}{{ printf "%s-%s" (printf "%s-%s" .ctx.Release.Name .c | trunc 52 | trimSuffix "-") (.data | sha256sum | trunc 10) }}{{- end -}}
