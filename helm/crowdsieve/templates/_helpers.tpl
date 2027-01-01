{{/*
Expand the name of the chart.
*/}}
{{- define "crowdsieve.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "crowdsieve.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "crowdsieve.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "crowdsieve.labels" -}}
helm.sh/chart: {{ include "crowdsieve.chart" . }}
{{ include "crowdsieve.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "crowdsieve.selectorLabels" -}}
app.kubernetes.io/name: {{ include "crowdsieve.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create the name of the service account to use
*/}}
{{- define "crowdsieve.serviceAccountName" -}}
{{- if .Values.crowdsieve.serviceAccount.create }}
{{- default (include "crowdsieve.fullname" .) .Values.crowdsieve.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.crowdsieve.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
CrowdSieve image
*/}}
{{- define "crowdsieve.image" -}}
{{- $tag := .Values.crowdsieve.image.tag | default .Chart.AppVersion }}
{{- printf "%s:%s" .Values.crowdsieve.image.repository $tag }}
{{- end }}

{{/*
CrowdSieve internal service URL (for CrowdSec LAPI to connect to)
*/}}
{{- define "crowdsieve.internalUrl" -}}
{{- printf "http://%s:%d/" (include "crowdsieve.fullname" .) (int .Values.crowdsieve.service.proxyPort) }}
{{- end }}

{{/*
Name of the Secret that holds the online_api_credentials.yaml rendered by this
chart. Not "-capi-credentials": the crowdsec subchart has a Secret named
<release>-capi-credentials, and fullname may be the release name.
*/}}
{{- define "crowdsieve.capiCredentialsSecretName" -}}
{{- printf "%s-online-api-credentials" (include "crowdsieve.fullname" .) }}
{{- end }}

{{/*
Name of the deprecated ConfigMap that held this file up to 0.7.1.
*/}}
{{- define "crowdsieve.capiCredentialsLegacyName" -}}
{{- printf "%s-capi-credentials" (include "crowdsieve.fullname" .) }}
{{- end }}

{{/*
Content of online_api_credentials.yaml, mounted by the CrowdSec LAPI.
*/}}
{{- define "crowdsieve.capiCredentialsFile" -}}
url: {{ include "crowdsieve.internalUrl" . }}
{{- if .Values.capiCredentials.existingSecret }}
# Credentials are in the Secret {{ .Values.capiCredentials.existingSecret }}: mount it instead of this file
{{- else if and .Values.capiCredentials.login .Values.capiCredentials.password }}
login: {{ .Values.capiCredentials.login | quote }}
password: {{ .Values.capiCredentials.password | quote }}
{{- else }}
# WARNING: No CAPI credentials configured
# Set capiCredentials.login and capiCredentials.password in values
# Or use capiCredentials.existingSecret to reference an existing secret
{{- end }}
{{- end }}

{{/*
"true" when one of the LAPI volumes mounts the given ConfigMap or Secret, empty
otherwise. Arguments: volumes, kind (configMap or secret), name.
*/}}
{{- define "crowdsieve.volumeMounted" -}}
{{- $args := . }}
{{- $nameKey := ternary "secretName" "name" (eq .kind "secret") }}
{{- $found := false }}
{{- range .volumes }}
{{- $source := get . $args.kind | default dict }}
{{- if eq (get $source $nameKey | toString) $args.name }}
{{- $found = true }}
{{- end }}
{{- $projected := .projected | default dict }}
{{- range $projected.sources }}
{{- $source := get . $args.kind | default dict }}
{{- if eq (get $source "name" | toString) $args.name }}
{{- $found = true }}
{{- end }}
{{- end }}
{{- end }}
{{- if $found }}true{{ end }}
{{- end }}

{{/*
"true" when crowdsec.lapi.extraVolumes still mounts the CAPI credentials from
the ConfigMap rendered by chart versions up to 0.7.1, empty otherwise.
*/}}
{{- define "crowdsieve.capiCredentialsLegacyMount" -}}
{{- include "crowdsieve.volumeMounted" (dict "volumes" .Values.crowdsec.lapi.extraVolumes "kind" "configMap" "name" (include "crowdsieve.capiCredentialsLegacyName" .)) }}
{{- end }}

{{/*
"true" when crowdsec.lapi.extraVolumes mounts capiCredentials.existingSecret.
*/}}
{{- define "crowdsieve.capiExistingSecretMounted" -}}
{{- include "crowdsieve.volumeMounted" (dict "volumes" .Values.crowdsec.lapi.extraVolumes "kind" "secret" "name" .Values.capiCredentials.existingSecret) }}
{{- end }}

{{/*
Host names accepted by the dashboard when it runs without authentication:
ingress hosts, public URL, service names and dashboard.allowedHosts.
*/}}
{{- define "crowdsieve.dashboardAllowedHosts" -}}
{{- $service := include "crowdsieve.fullname" . }}
{{- $hosts := list (printf "%s.%s" $service .Release.Namespace) (printf "%s.%s.svc" $service .Release.Namespace) (printf "%s.%s.svc.cluster.local" $service .Release.Namespace) }}
{{- if .Values.crowdsieve.ingress.enabled }}
{{- range .Values.crowdsieve.ingress.hosts }}
{{- $hosts = append $hosts .host }}
{{- end }}
{{- end }}
{{- $hosts = append $hosts .Values.crowdsieve.dashboard.publicUrl }}
{{- $allowedHosts := .Values.crowdsieve.dashboard.allowedHosts | default list }}
{{- if kindIs "string" $allowedHosts }}
{{- $allowedHosts = splitList "," (nospace $allowedHosts) }}
{{- end }}
{{- $hosts = concat $hosts $allowedHosts }}
{{- $hosts | compact | uniq | join "," }}
{{- end }}

{{/*
Dashboard API key - use provided value, existing secret value, or generate a new one.
Priority: 1) User-provided value, 2) Existing secret value (for upgrades), 3) New random value
*/}}
{{- define "crowdsieve.dashboardApiKey" -}}
{{- if .Values.crowdsieve.dashboard.apiKey -}}
{{- .Values.crowdsieve.dashboard.apiKey -}}
{{- else -}}
{{- $secretName := printf "%s-dashboard" (include "crowdsieve.fullname" .) -}}
{{- $existingSecret := lookup "v1" "Secret" .Release.Namespace $secretName -}}
{{- if and $existingSecret $existingSecret.data (index $existingSecret.data "api-key") -}}
{{- index $existingSecret.data "api-key" | b64dec -}}
{{- else -}}
{{- /* Generate a random 32-character alphanumeric key for new installations */ -}}
{{- randAlphaNum 32 -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
OIDC session secret - use provided value, existing secret value, or generate a new one.
Priority: 1) User-provided value, 2) Existing secret value (for upgrades), 3) New random value.
Reusing the existing value keeps user sessions valid across helm upgrades.
*/}}
{{- define "crowdsieve.sessionSecret" -}}
{{- if .Values.crowdsieve.dashboard.oidc.session.secret -}}
{{- .Values.crowdsieve.dashboard.oidc.session.secret -}}
{{- else -}}
{{- $secretName := printf "%s-oidc" (include "crowdsieve.fullname" .) -}}
{{- $existingSecret := lookup "v1" "Secret" .Release.Namespace $secretName -}}
{{- if and $existingSecret $existingSecret.data (index $existingSecret.data "session-secret") -}}
{{- index $existingSecret.data "session-secret" | b64dec -}}
{{- else -}}
{{- /* Generate a random 64-character alphanumeric secret for new installations */ -}}
{{- randAlphaNum 64 -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Validate CrowdSieve configuration
*/}}
{{- define "crowdsieve.validateConfig" -}}
{{- if .Values.crowdsieve.enabled }}
{{- $session := .Values.crowdsieve.dashboard.oidc.session }}
{{- if and .Values.crowdsieve.dashboard.oidc.enabled $session.secret (lt (len $session.secret) 32) }}
{{- fail "CrowdSieve: crowdsieve.dashboard.oidc.session.secret must be at least 32 characters long (generate one with: openssl rand -hex 32), or leave it empty to auto-generate one." }}
{{- end }}
{{- if and (gt (int .Values.crowdsieve.replicaCount) 1) (ne .Values.crowdsieve.storage.type "postgres") }}
{{- fail "CrowdSieve: replicaCount > 1 requires PostgreSQL. Set crowdsieve.storage.type=postgres or use replicaCount=1 with SQLite." }}
{{- end }}
{{- if eq .Values.crowdsieve.storage.type "postgres" }}
{{- $pg := .Values.crowdsieve.storage.postgres }}
{{- if not $pg.host }}
{{- fail "CrowdSieve: crowdsieve.storage.postgres.host is required when using PostgreSQL." }}
{{- end }}
{{- if not $pg.database }}
{{- fail "CrowdSieve: crowdsieve.storage.postgres.database is required when using PostgreSQL." }}
{{- end }}
{{- if not $pg.user }}
{{- fail "CrowdSieve: crowdsieve.storage.postgres.user is required when using PostgreSQL." }}
{{- end }}
{{- if and (not $pg.password) (not $pg.existingSecret) }}
{{- fail "CrowdSieve: crowdsieve.storage.postgres.password or crowdsieve.storage.postgres.existingSecret is required when using PostgreSQL." }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Validate CrowdSec LAPI configuration
*/}}
{{- define "crowdsieve.validateCrowdsecConfig" -}}
{{- if and .Values.crowdsec.enabled .Values.crowdsec.lapi.enabled }}
{{- if and (gt (int .Values.crowdsec.lapi.replicas) 1) (ne (default "sqlite" .Values.crowdsec.lapi.database.type) "postgres") }}
{{- fail "CrowdSec LAPI: replicas > 1 requires PostgreSQL. Set crowdsec.lapi.database.type=postgres or use replicas=1 with SQLite." }}
{{- end }}
{{- if eq (default "sqlite" .Values.crowdsec.lapi.database.type) "postgres" }}
{{- $pg := .Values.crowdsec.lapi.database.postgres }}
{{- if not $pg.host }}
{{- fail "CrowdSec LAPI: crowdsec.lapi.database.postgres.host is required when using PostgreSQL." }}
{{- end }}
{{- if not $pg.database }}
{{- fail "CrowdSec LAPI: crowdsec.lapi.database.postgres.database is required when using PostgreSQL." }}
{{- end }}
{{- if not $pg.user }}
{{- fail "CrowdSec LAPI: crowdsec.lapi.database.postgres.user is required when using PostgreSQL." }}
{{- end }}
{{- if and (not $pg.password) (not $pg.existingSecret) }}
{{- fail "CrowdSec LAPI: crowdsec.lapi.database.postgres.password or crowdsec.lapi.database.postgres.existingSecret is required when using PostgreSQL." }}
{{- end }}
{{- /* Check that DB_PASSWORD env var is configured */ -}}
{{- $hasDbPassword := false }}
{{- range .Values.crowdsec.lapi.env }}
{{- if eq .name "DB_PASSWORD" }}
{{- $hasDbPassword = true }}
{{- end }}
{{- end }}
{{- if not $hasDbPassword }}
{{- fail "CrowdSec LAPI: when using PostgreSQL, you must configure DB_PASSWORD in crowdsec.lapi.env. See values-postgres.yaml for a complete example." }}
{{- end }}
{{- /* Check that db-config volume mount is configured */ -}}
{{- $hasDbConfigMount := false }}
{{- range .Values.crowdsec.lapi.extraVolumeMounts }}
{{- if eq .mountPath "/etc/crowdsec/config.yaml.local" }}
{{- $hasDbConfigMount = true }}
{{- end }}
{{- end }}
{{- if not $hasDbConfigMount }}
{{- fail "CrowdSec LAPI: when using PostgreSQL, you must configure extraVolumeMounts to mount db-config at /etc/crowdsec/config.yaml.local. See values-postgres.yaml for a complete example." }}
{{- end }}
{{- end }}
{{- end }}
{{- end }}
