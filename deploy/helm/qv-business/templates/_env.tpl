{{/* The data of each environment ConfigMap, one template per component: the ConfigMap and the Deployment that reads it both take the name from the content. */}}
{{- define "qv.env.core" -}}
{{- $env := default "" .Values.core.env -}}
{{- if not (has $env (list "" "dev" "test")) }}{{ fail "core.env must be empty (production), dev or test" }}{{ end -}}
{{- if and $env .Values.images.core.digest }}{{ fail "core.env dev or test with an image referenced by digest: dev and test run images referenced by tag; production runs digests and core.env empty" }}{{ end -}}
{{- with $env }}
QV_ENV: {{ . | quote }}
{{- end }}
QV_HTTP_ADDR: {{ printf "0.0.0.0:%d" (int .Values.core.port) | quote }}
DATABASE_URL: {{ include "qv.dsn" (dict "ctx" . "role" "qv_core" "dir" "/etc/qv/tls") | quote }}
QV_TEMPORAL_ADDR: {{ .Values.temporal.address | quote }}
QV_OIDC_ISSUER: {{ .Values.oidc.issuer | quote }}
QV_OIDC_AUDIENCE: {{ .Values.oidc.audience | quote }}
QV_OIDC_ROLES_CLAIM: {{ .Values.oidc.rolesClaim | quote }}
QV_OIDC_STEPUP_ACR: {{ .Values.oidc.stepupAcr | quote }}
QV_CORE_SERVICE_ALLOW: {{ ternary (printf "%s,business/agentgate" .Values.serviceAllow) .Values.serviceAllow (and .Values.agentgate .Values.agentgate.enabled) | quote }}
{{- with .Values.oidc.jwksUrl }}
QV_OIDC_JWKS_URL: {{ . | quote }}
{{- end }}
{{- with .Values.oidc.roleMap }}
QV_OIDC_ROLE_MAP: {{ . | quote }}
{{- end }}
{{- with .Values.oidc.serviceClients }}
QV_OIDC_SERVICE_CLIENTS: {{ . | quote }}
{{- end }}
{{- if .Values.oidc.caSecret }}
QV_OIDC_CA_FILE: /etc/qv/oidc/ca.crt
{{- end }}
{{- with include "qv.approvalOrigins" . }}
QV_APPROVAL_ORIGINS: {{ . | quote }}
{{- end }}
{{- if .Values.console.enabled }}
QV_CONSOLE: "1"
QV_CONSOLE_ORG: {{ required "console.org is required when console.enabled" .Values.console.org | quote }}
{{- with .Values.console.origins }}
QV_CONSOLE_ORIGINS: {{ . | quote }}
{{- end }}
QV_APPROVAL_PAGE_ORIGIN: {{ include "qv.approvalPageOrigin" . | quote }}
{{- with .Values.console.changeTTL }}
QV_CHANGE_TTL: {{ . | quote }}
{{- end }}
{{- end }}
{{- if .Values.metrics.enabled }}
QV_METRICS_ALLOW_NON_LOOPBACK: "1"
QV_CORE_METRICS_LISTEN: {{ printf "0.0.0.0:%d" (int .Values.metrics.port) | quote }}
{{- end }}
{{- if .Values.dkg.adminKeys }}
{{- if not .Values.console.enabled }}{{ fail "dkg.adminKeys needs console.enabled" }}{{ end }}
QV_DKG_ADMIN_KEYS: {{ join "," .Values.dkg.adminKeys | quote }}
QV_DKG_THRESHOLD: {{ .Values.dkg.threshold | quote }}
QV_DKG_DOMAIN: {{ .Values.dkg.domain | quote }}
QV_DKG_MAX_WINDOW: {{ .Values.dkg.maxWindow | quote }}
{{- with .Values.dkg.identities }}
QV_DKG_ADMIN_IDENTITIES: {{ join "," . | quote }}
{{- end }}
{{- end }}
{{- include "qv.tlsEnv" (dict "ctx" . "dir" "/etc/qv/tls") | nindent 0 }}
{{- include "qv.healthEnv" .Values.core.probes | nindent 0 }}
{{- end -}}

{{- define "qv.env.worker" -}}
{{- $env := default "" .Values.worker.env -}}
{{- if not (has $env (list "" "dev" "test")) }}{{ fail "worker.env must be empty (production), dev or test" }}{{ end -}}
{{- if and $env .Values.images.worker.digest }}{{ fail "worker.env dev or test with an image referenced by digest: dev and test run images referenced by tag; production runs digests and worker.env empty" }}{{ end -}}
{{- with $env }}
QV_ENV: {{ . | quote }}
{{- end }}
DATABASE_URL: {{ include "qv.dsn" (dict "ctx" . "role" "qv_worker" "dir" "/etc/qv/tls") | quote }}
QV_TEMPORAL_ADDR: {{ .Values.temporal.address | quote }}
QV_KAFKA_BROKERS: {{ .Values.kafka.brokers | quote }}
{{- if .Values.console.enabled }}
QV_CONSOLE_ORG: {{ required "console.org is required when console.enabled" .Values.console.org | quote }}
{{- end }}
{{- if .Values.idp.keycloak.enabled }}
{{- if not (has $env (list "dev" "test")) }}{{ fail "idp.keycloak.enabled is for dev and test only (worker.env dev or test) until the onboarding flow (V13) uses the adapter" }}{{ end }}
QV_IDP_KEYCLOAK_URL: {{ required "idp.keycloak.url is required when idp.keycloak.enabled" .Values.idp.keycloak.url | quote }}
QV_IDP_REALM: {{ .Values.idp.keycloak.realm | quote }}
QV_IDP_CREDENTIALS_DIR: /etc/qv/idp
QV_IDP_AUDIENCE: {{ .Values.oidc.audience | quote }}
{{- if .Values.oidc.caSecret }}
QV_IDP_CA_FILE: /etc/qv/oidc/ca.crt
{{- end }}
{{- if .Values.idp.delivery.k8sSecret.enabled }}
QV_IDP_K8S_NAMESPACE: {{ required "idp.delivery.k8sSecret.namespace is required" .Values.idp.delivery.k8sSecret.namespace | quote }}
QV_IDP_K8S_TARGET: {{ required "idp.delivery.k8sSecret.name is required" .Values.idp.delivery.k8sSecret.name | quote }}
{{- end }}
{{- else if .Values.idp.delivery.k8sSecret.enabled }}{{ fail "idp.delivery.k8sSecret.enabled needs idp.keycloak.enabled" }}
{{- end }}
{{- if .Values.dkg.adminKeys }}
QV_DKG_THRESHOLD: {{ .Values.dkg.threshold | quote }}
QV_DKG_DOMAIN: {{ .Values.dkg.domain | quote }}
QV_DKG_MAX_WINDOW: {{ .Values.dkg.maxWindow | quote }}
{{- end }}
{{- if .Values.gateCert.enabled }}
{{- if not .Values.console.enabled }}{{ fail "gateCert.enabled needs console.enabled (the Gate registry is read for console.org)" }}{{ end }}
QV_GATE_CERT_OPENBAO_URL: {{ required "gateCert.openbao is required when gateCert.enabled" .Values.gateCert.openbao | quote }}
QV_GATE_CERT_TOKEN_FILE: /etc/qv/gate-cert/token
{{- if .Values.gateCert.caSecret }}
QV_GATE_CERT_CA_FILE: /etc/qv/gate-cert-ca/ca.crt
{{- end }}
{{- end }}
{{- if .Values.custody.autoApprover.enabled }}
QV_AUTO_APPROVER_KEY_FILE: /etc/qv/approver/{{ .Values.custody.autoApprover.key }}
{{- end }}
{{- if .Values.metrics.enabled }}
QV_METRICS_ALLOW_NON_LOOPBACK: "1"
QV_WORKER_METRICS_LISTEN: {{ printf "0.0.0.0:%d" (int .Values.metrics.port) | quote }}
{{- end }}
{{- include "qv.tlsEnv" (dict "ctx" . "dir" "/etc/qv/tls") | nindent 0 }}
{{- include "qv.healthEnv" .Values.worker.probes | nindent 0 }}
{{- end -}}

{{- define "qv.env.relay" -}}
DATABASE_URL: {{ include "qv.dsn" (dict "ctx" . "role" "qv_relay" "dir" "/etc/qv/tls") | quote }}
QV_KAFKA_BROKERS: {{ .Values.kafka.brokers | quote }}
{{- if .Values.metrics.enabled }}
QV_METRICS_ALLOW_NON_LOOPBACK: "1"
{{- end }}
{{- include "qv.tlsEnv" (dict "ctx" . "dir" "/etc/qv/tls") | nindent 0 }}
{{- include "qv.healthEnv" .Values.relay.probes | nindent 0 }}
{{- end -}}

{{- define "qv.env.archiver" -}}
QV_KAFKA_BROKERS: {{ .Values.kafka.brokers | quote }}
QV_ARCHIVE_BUCKET: {{ .Values.archive.bucket | quote }}
QV_ARCHIVE_REGION: {{ .Values.archive.region | quote }}
{{- with .Values.archive.endpoint }}
QV_ARCHIVE_ENDPOINT: {{ . | quote }}
{{- end }}
{{- if .Values.archive.credentialsSecret }}
QV_ARCHIVE_ACCESS_KEY_FILE: /etc/qv/archive/{{ .Values.archive.accessKeyKey }}
QV_ARCHIVE_SECRET_KEY_FILE: /etc/qv/archive/{{ .Values.archive.secretKeyKey }}
{{- end }}
{{- if .Values.archive.tls.secretName }}
QV_ARCHIVE_TLS_CERT: /etc/qv/archive-tls/tls.crt
QV_ARCHIVE_TLS_KEY: /etc/qv/archive-tls/tls.key
QV_ARCHIVE_TLS_CA: /etc/qv/archive-tls/ca.crt
{{- end }}
{{- if .Values.metrics.enabled }}
QV_METRICS_ALLOW_NON_LOOPBACK: "1"
{{- end }}
{{- include "qv.tlsEnv" (dict "ctx" . "dir" "/etc/qv/tls") | nindent 0 }}
{{- include "qv.healthEnv" .Values.archiver.probes | nindent 0 }}
{{- end -}}

{{- define "qv.env.approval" -}}
QV_APPROVAL_LISTEN: {{ printf "0.0.0.0:%d" (int .Values.approval.port) | quote }}
QV_APPROVAL_DIR: /srv/approval
QV_OIDC_ISSUER: {{ .Values.oidc.issuer | quote }}
QV_APPROVAL_CLIENT_ID: {{ .Values.approval.clientId | quote }}
QV_APPROVAL_API: {{ printf "https://%s" .Values.ingress.public.host | quote }}
{{- with .Values.console.origins }}
{{- if $.Values.console.enabled }}
QV_APPROVAL_RETURN_ORIGINS: {{ . | quote }}
{{- end }}
{{- end }}
{{- with .Values.approval.assetDecimals }}
QV_APPROVAL_ASSET_DECIMALS: {{ . | quote }}
{{- end }}
{{- end -}}
