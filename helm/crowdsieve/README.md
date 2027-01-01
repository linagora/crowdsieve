# CrowdSieve Helm Chart

This Helm chart deploys [CrowdSieve](https://github.com/linagora/crowdsieve) with [CrowdSec](https://crowdsec.net/) on Kubernetes.

## Overview

CrowdSieve is a filtering proxy that sits between CrowdSec LAPI instances and the CrowdSec CAPI (Central API). It provides:

- **Alert filtering** before forwarding to CAPI
- **Local dashboard** for alert visualization
- **GeoIP enrichment** of alerts
- **Client validation** against CAPI
- **Data retention and archival**

```
┌─────────────────┐     ┌─────────────────┐     ┌─────────────────┐
│  CrowdSec LAPI  │────▶│   CrowdSieve    │────▶│  CrowdSec CAPI  │
│    (Agent)      │     │  (Filter Proxy) │     │ (api.crowdsec.net)
└─────────────────┘     └─────────────────┘     └─────────────────┘
                               │
                               ▼
                        ┌─────────────────┐
                        │    Dashboard    │
                        │   (Port 3000)   │
                        └─────────────────┘
```

## Prerequisites

- Kubernetes 1.19+
- Helm 3.2.0+
- PV provisioner support (for persistence)

## Installation

### Add the Helm repository

```bash
helm repo add crowdsieve https://linagora.github.io/crowdsieve
helm repo update
```

### Install the chart

```bash
helm install crowdsieve crowdsieve/crowdsieve -n security --create-namespace
```

### Install from local chart (development)

```bash
# Clone the repository
git clone https://github.com/linagora/crowdsieve.git
cd crowdsieve

# Update dependencies
helm dependency update ./helm/crowdsieve

# Install the chart
helm install crowdsieve ./helm/crowdsieve -n security --create-namespace
```

### Install with custom values

```bash
helm install crowdsieve ./helm/crowdsieve \
  -f ./helm/crowdsieve/values-example.yaml \
  -n security --create-namespace
```

## Configuration

### Important: Configuring CrowdSec to use CrowdSieve

The CrowdSec LAPI needs to be configured to send alerts to CrowdSieve instead of the official CAPI. This is done by mounting a custom `online_api_credentials.yaml` file.

**Step 1:** Determine the prefix of the resource names, called `<fullname>` below. It is the release name when that name contains `crowdsieve`, otherwise `<release-name>-crowdsieve`; `fullnameOverride` replaces it. The commands of this page use the release name `crowdsieve`, so the prefix is `crowdsieve`. The examples with `my-release` use the prefix `my-release-crowdsieve`.

**Step 2:** Update your values to include the correct Secret name:

```yaml
crowdsec:
  lapi:
    extraVolumeMounts:
      - name: online-api-credentials
        mountPath: /etc/crowdsec/online_api_credentials.yaml
        subPath: online_api_credentials.yaml
        readOnly: true

    extraVolumes:
      - name: online-api-credentials
        secret:
          # Pattern: <fullname>-online-api-credentials
          secretName: crowdsieve-online-api-credentials
```

**Step 3:** Configure CAPI credentials:

```yaml
capiCredentials:
  login: 'your-machine-id'
  password: 'your-machine-password'
```

To get your credentials:

```bash
# Register with CrowdSec Central API
cscli capi register

# View your credentials
cat /etc/crowdsec/online_api_credentials.yaml
```

The chart stores them in the Secret `<fullname>-online-api-credentials`, created only when both are set. If you manage a Secret of that name yourself (External Secrets, Sealed Secrets...), leave them empty and set `existingSecret`.

> **Upgrading from 0.7.1 or older:** the credentials were in the ConfigMap `<fullname>-capi-credentials`. Values that still mount it (`configMap:` with `name:`) keep working, but the password then stays readable in that ConfigMap: change the volume to `secret:` with the new `secretName:` as above. The password also remains in the Helm release history and in old backups; renew it if people who should not know it could read them.

#### Using an existing secret for the CAPI credentials

The Secret must contain the whole file, with the URL of the CrowdSieve service, under the `online_api_credentials.yaml` key:

```bash
cat > online_api_credentials.yaml <<'EOF'
url: http://crowdsieve:8080/
login: your-machine-id
password: your-machine-password
EOF
kubectl create secret generic my-capi-credentials -n security \
  --from-file=online_api_credentials.yaml
```

Reference it and mount it in the LAPI (with the `extraVolumeMounts` of step 2):

```yaml
capiCredentials:
  existingSecret: my-capi-credentials

crowdsec:
  lapi:
    extraVolumes:
      - name: online-api-credentials
        secret:
          secretName: my-capi-credentials
```

### Key Values

| Parameter                                           | Description                                           | Default                    |
| --------------------------------------------------- | ----------------------------------------------------- | -------------------------- |
| `crowdsieve.enabled`                                | Enable CrowdSieve                                     | `true`                     |
| `crowdsieve.strategy`                               | Deployment update strategy (use RollingUpdate with PostgreSQL for zero-downtime) | `{type: Recreate}` |
| `crowdsieve.proxy.capiUrl`                          | URL of CrowdSec CAPI                                  | `https://api.crowdsec.net` |
| `crowdsieve.proxy.forwardEnabled`                   | Forward alerts to CAPI                                | `true`                     |
| `crowdsieve.dashboard.port`                         | Dashboard port                                        | `3000`                     |
| `crowdsieve.dashboard.apiKey`                       | API key for dashboard auth                            | `""`                       |
| `crowdsieve.dashboard.allowedHosts`                 | Extra host names accepted without authentication      | `[]`                       |
| `crowdsieve.dashboard.auth.operatorGroups`          | Groups that may write, others read-only               | `""` (everyone writes)     |
| `crowdsieve.dashboard.auth.headers.groupsHeader`    | Headers mode: header with the user's groups           | `X-Forwarded-Groups`       |
| `crowdsieve.dashboard.oidc.enabled`                 | Enable OIDC authentication                            | `false`                    |
| `crowdsieve.dashboard.oidc.issuer`                  | OIDC Issuer URL                                       | `""`                       |
| `crowdsieve.dashboard.oidc.clientId`                | OIDC Client ID                                        | `""`                       |
| `crowdsieve.dashboard.oidc.clientSecret`            | OIDC Client Secret                                    | `""`                       |
| `crowdsieve.dashboard.oidc.existingSecret`          | Use existing secret for OIDC                          | `""`                       |
| `crowdsieve.dashboard.oidc.groupsClaim`             | Claim with the groups (ID token, else userinfo)       | `groups`                   |
| `crowdsieve.dashboard.oidc.scopes`                  | Scopes requested at sign-in                           | `openid email profile`     |
| `crowdsieve.dashboard.oidc.session.secret`          | Session secret, 32+ chars (auto-generated if empty)   | `""`                       |
| `crowdsieve.dashboard.oidc.session.cookieSecure`    | Session cookie secure flag                            | `true`                     |
| `crowdsieve.dashboard.oidc.keys.jwsEnabled`         | Enable private_key_jwt auth (replaces client_secret)  | `false`                    |
| `crowdsieve.dashboard.oidc.keys.jwsAlgorithm`       | JWS signing algorithm                                 | `RS256`                    |
| `crowdsieve.dashboard.oidc.keys.jweEnabled`         | Enable JWE encryption                                 | `false`                    |
| `crowdsieve.dashboard.oidc.keys.jweAlgorithm`       | JWE encryption algorithm                              | `RSA-OAEP-256`             |
| `crowdsieve.dashboard.oidc.keys.rotationDays`       | Key rotation interval in days                         | `""`                       |
| `crowdsieve.logging.level`                          | Log level                                             | `info`                     |
| `crowdsieve.storage.type`                           | Storage backend: `sqlite` or `postgres`               | `sqlite`                   |
| `crowdsieve.storage.retentionDays`                  | Alert retention days                                  | `30`                       |
| `crowdsieve.storage.postgres.host`                  | PostgreSQL host                                       | `""`                       |
| `crowdsieve.storage.postgres.port`                  | PostgreSQL port                                       | `5432`                     |
| `crowdsieve.storage.postgres.database`              | PostgreSQL database                                   | `""`                       |
| `crowdsieve.storage.postgres.user`                  | PostgreSQL user                                       | `""`                       |
| `crowdsieve.storage.postgres.password`              | PostgreSQL password                                   | `""`                       |
| `crowdsieve.storage.postgres.ssl`                   | Enable SSL                                            | `false`                    |
| `crowdsieve.storage.postgres.sslRejectUnauthorized` | Reject unauthorized SSL certs                         | `true`                     |
| `crowdsieve.storage.postgres.poolSize`              | Connection pool size                                  | `10`                       |
| `crowdsieve.storage.postgres.existingSecret`        | Use existing secret                                   | `""`                       |
| `crowdsieve.storage.postgres.passwordKey`           | Key in existing secret                                | `password`                 |
| `crowdsieve.geoip.enabled`                          | Enable GeoIP enrichment (uses DB-IP City Lite)        | `false`                    |
| `crowdsieve.persistence.enabled`                    | Enable persistence                                    | `true`                     |
| `crowdsieve.persistence.size`                       | PVC size                                              | `1Gi`                      |
| `crowdsieve.filters.mode`                           | Filter mode: `block` or `allow`                       | `block`                    |
| `crowdsieve.filters.rules`                          | Filter rules                                          | See values.yaml            |
| `crowdsieve.lapiServers.autoConfigureLocal`         | Auto-configure connection to local LAPI               | `true`                     |
| `crowdsieve.lapiServers.servers`                    | Additional LAPI servers to connect to                 | `[]`                       |
| `crowdsec.enabled`                                  | Enable CrowdSec subchart                              | `true`                     |
| `crowdsec.lapi.database.type`                       | CrowdSec LAPI storage backend: `sqlite` or `postgres` | `sqlite`                   |
| `crowdsec.lapi.database.postgres.host`              | CrowdSec PostgreSQL host                              | `""`                       |
| `crowdsec.lapi.database.postgres.port`              | CrowdSec PostgreSQL port                              | `5432`                     |
| `crowdsec.lapi.database.postgres.database`          | CrowdSec PostgreSQL database                          | `crowdsec`                 |
| `crowdsec.lapi.database.postgres.user`              | CrowdSec PostgreSQL user                              | `crowdsec`                 |
| `crowdsec.lapi.database.postgres.password`          | CrowdSec PostgreSQL password                          | `""`                       |
| `crowdsec.lapi.database.postgres.sslmode`           | CrowdSec PostgreSQL SSL mode                          | `disable`                  |
| `crowdsec.lapi.database.postgres.existingSecret`    | Use existing secret                                   | `""`                       |
| `crowdsec.lapi.database.postgres.passwordKey`       | Key in existing secret                                | `password`                 |
| `crowdsec.lapi.bouncers`                            | List of bouncers to pre-register                      | `[]`                       |
| `crowdsec.lapi.machines`                            | List of machines to pre-register                      | `[]`                       |
| `crowdsec.lapi.credentials.username`                | Agent username                                        | `""`                       |
| `crowdsec.lapi.credentials.password`                | Agent password                                        | `""`                       |
| `crowdsec.lapi.credentials.existingSecret`          | Use existing secret for credentials                   | `""`                       |
| `crowdsec.lapi.credentials.usernameKey`             | Username key in existing secret                       | `username`                 |
| `crowdsec.lapi.credentials.passwordKey`             | Password key in existing secret                       | `password`                 |
| `capiCredentials.login`                             | CrowdSec machine ID                                   | `""`                       |
| `capiCredentials.password`                          | CrowdSec password                                     | `""`                       |
| `capiCredentials.existingSecret`                    | Secret with an `online_api_credentials.yaml` key      | `""`                       |

### Filter Configuration

Filters are defined in `crowdsieve.filters.rules` as a map of filename to YAML content:

```yaml
crowdsieve:
  filters:
    mode: 'block' # "block" = matching alerts filtered, "allow" = only matching forwarded
    rules:
      # Block alerts without decisions
      00-no-decision.yaml: |
        name: "no-decision"
        description: "Block alerts without decisions"
        expression:
          empty:
            field: "decisions"

      # Block alerts from internal IPs
      10-internal-ips.yaml: |
        name: "internal-ips"
        description: "Block alerts from internal IP ranges"
        expression:
          or:
            - cidr:
                field: "source.ip"
                value: "10.0.0.0/8"
            - cidr:
                field: "source.ip"
                value: "192.168.0.0/16"
```

### PostgreSQL Backend

By default, CrowdSieve uses SQLite for storage. For production deployments with multiple replicas, you can use PostgreSQL instead.

#### Using PostgreSQL with password in values

```yaml
crowdsieve:
  replicaCount: 3 # Requires PostgreSQL
  storage:
    type: 'postgres'
    postgres:
      host: 'postgres.database.svc.cluster.local'
      port: 5432
      database: 'crowdsieve'
      user: 'crowdsieve'
      password: 'your-secure-password'
      ssl: true
      sslRejectUnauthorized: true # Set to false for self-signed certs
      poolSize: 10
```

> **OIDC with several replicas:** revoked sessions (back-channel logout, sign-out) are kept in the memory of each pod. Only the pod that received the logout rejects the session; the others accept it until the access token expires. Use one replica if you rely on back-channel logout, or keep the access token lifetime short.

#### Using PostgreSQL with existing secret

```yaml
crowdsieve:
  storage:
    type: 'postgres'
    postgres:
      host: 'postgres.database.svc.cluster.local'
      database: 'crowdsieve'
      user: 'crowdsieve'
      existingSecret: 'my-postgres-credentials'
      passwordKey: 'password' # Key in the secret
```

**Note:** When using PostgreSQL, the PVC for SQLite is not needed:

```yaml
crowdsieve:
  persistence:
    enabled: false # Not needed for PostgreSQL
```

### CrowdSec LAPI PostgreSQL Backend

By default, CrowdSec LAPI uses SQLite for its internal database. For High Availability (HA) deployments with multiple LAPI replicas, you can configure CrowdSec to use PostgreSQL.

> **Tip:** For a complete ready-to-use PostgreSQL configuration (both CrowdSieve and CrowdSec), see [`values-postgres.yaml`](values-postgres.yaml). Copy it and update the connection details and release name.

#### Step 1: Configure the database settings

```yaml
crowdsec:
  lapi:
    replicas: 2 # Safe to scale with PostgreSQL
    database:
      type: 'postgres'
      postgres:
        host: 'postgres.database.svc.cluster.local'
        port: 5432
        database: 'crowdsec'
        user: 'crowdsec'
        password: 'your-secure-password'
        sslmode: 'disable' # or: require, verify-ca, verify-full
```

#### Step 2: Configure extraVolumes, extraVolumeMounts and env

> **Important:** This step is **mandatory** for PostgreSQL to work. The chart creates a ConfigMap with the database configuration, but you must manually configure the volume mounts and environment variables to inject them into the CrowdSec LAPI pod.

> **Warning:** If you also configure `crowdsec.config.config.yaml.local` in your values, there will be a conflict. The volume mount takes precedence and will override any `config.yaml.local` content set via the subchart's config mechanism. Choose one method or the other.

Update your values to mount the database configuration and inject the password. Replace `my-release` with your actual Helm release name:

```yaml
crowdsec:
  lapi:
    # Add DB_PASSWORD environment variable
    env:
      - name: DB_PASSWORD
        valueFrom:
          secretKeyRef:
            name: my-release-crowdsieve-crowdsec-postgres # <release-name>-crowdsieve-crowdsec-postgres
            key: password

    extraVolumeMounts:
      - name: online-api-credentials
        mountPath: /etc/crowdsec/online_api_credentials.yaml
        subPath: online_api_credentials.yaml
        readOnly: true
      # Add the db-config volume mount for PostgreSQL
      - name: db-config
        mountPath: /etc/crowdsec/config.yaml.local
        subPath: config.yaml.local
        readOnly: true

    extraVolumes:
      - name: online-api-credentials
        secret:
          secretName: my-release-crowdsieve-online-api-credentials # <release-name>-crowdsieve-online-api-credentials
      # Add the db-config volume for PostgreSQL
      - name: db-config
        configMap:
          name: my-release-crowdsieve-crowdsec-db-config # <release-name>-crowdsieve-crowdsec-db-config
```

#### Using an existing secret for CrowdSec PostgreSQL

```yaml
crowdsec:
  lapi:
    database:
      type: 'postgres'
      postgres:
        host: 'postgres.database.svc.cluster.local'
        database: 'crowdsec'
        user: 'crowdsec'
        existingSecret: 'my-crowdsec-db-credentials'
        passwordKey: 'password'

    env:
      - name: DB_PASSWORD
        valueFrom:
          secretKeyRef:
            name: my-crowdsec-db-credentials
            key: password
```

### Pre-registering Bouncers

You can pre-register bouncers with API keys that will be available when CrowdSec LAPI starts. This is useful for automated deployments where bouncers need to connect immediately.

#### Step 1: Define bouncers in values

```yaml
crowdsec:
  lapi:
    bouncers:
      - name: 'nginx'
        key: 'my-secret-bouncer-key-123'
      - name: 'traefik'
        key: 'another-bouncer-key-456'
```

#### Step 2: Configure environment variables

Add the `BOUNCER_KEY_<name>` environment variables to reference the secret. Replace `my-release` with your actual Helm release name:

```yaml
crowdsec:
  lapi:
    env:
      - name: BOUNCER_KEY_nginx
        valueFrom:
          secretKeyRef:
            name: my-release-crowdsieve-crowdsec-bouncers
            key: bouncer-key-nginx
      - name: BOUNCER_KEY_traefik
        valueFrom:
          secretKeyRef:
            name: my-release-crowdsieve-crowdsec-bouncers
            key: bouncer-key-traefik
```

The bouncers will be automatically registered when LAPI starts and can connect using their respective keys.

> **Note:** The `BOUNCER_KEY_<name>` environment variables are a convention supported by the official CrowdSec Docker image. The CrowdSec container reads these variables at startup and automatically registers the bouncers. This works with the CrowdSec Helm subchart because it uses the official Docker image.

### Pre-registering Machines

You can pre-register machines (agents/watchers) with credentials that will be created when CrowdSec LAPI starts. This is useful for multi-server setups where remote agents need to connect to the central LAPI.

Unlike bouncers, machines require a registration script because CrowdSec Docker doesn't natively support `MACHINE_*` environment variables. This chart provides a registration script that runs via a `postStart` lifecycle hook.

#### Step 1: Define machines in values

```yaml
crowdsec:
  lapi:
    machines:
      - name: 'server-1'
        password: 'secure-password-for-server-1'
      - name: 'server-2'
        password: 'secure-password-for-server-2'
```

#### Step 2: Configure volumes, mounts, env, and lifecycle

Add the registration script volume, password environment variables, and lifecycle hook. Replace `my-release` with your actual Helm release name:

```yaml
crowdsec:
  lapi:
    env:
      - name: MACHINE_SERVER_1_PASSWORD
        valueFrom:
          secretKeyRef:
            name: my-release-crowdsieve-crowdsec-machines
            key: machine-server-1-password
      - name: MACHINE_SERVER_2_PASSWORD
        valueFrom:
          secretKeyRef:
            name: my-release-crowdsieve-crowdsec-machines
            key: machine-server-2-password

    extraVolumes:
      - name: online-api-credentials
        secret:
          secretName: my-release-crowdsieve-online-api-credentials
      - name: machines-script
        configMap:
          name: my-release-crowdsieve-crowdsec-machines
          defaultMode: 0755

    extraVolumeMounts:
      - name: online-api-credentials
        mountPath: /etc/crowdsec/online_api_credentials.yaml
        subPath: online_api_credentials.yaml
        readOnly: true
      - name: machines-script
        mountPath: /scripts/register-machines.sh
        subPath: register-machines.sh
        readOnly: true

    lifecycle:
      postStart:
        exec:
          command:
            ['/bin/sh', '-c', 'nohup /scripts/register-machines.sh > /tmp/machines.log 2>&1 &']
```

#### Step 3: Connect remote agents

On your remote servers, configure the CrowdSec agent to connect to LAPI using the registered credentials:

```yaml
# On remote server: /etc/crowdsec/local_api_credentials.yaml
url: http://<lapi-service>:8080
login: server-1
password: secure-password-for-server-1
```

> **Note:** The machine names defined in `machines` become the login usernames for connecting agents. The passwords are stored in a Kubernetes Secret and injected as environment variables with the pattern `MACHINE_<NAME>_PASSWORD` (name is uppercased with `-` replaced by `_`).

### Agent Credentials

You can configure custom credentials for agents (watchers) connecting to LAPI instead of using auto-generated ones.

#### Step 1: Define credentials in values

```yaml
crowdsec:
  lapi:
    credentials:
      username: 'my-agent'
      password: 'my-secure-password'
```

#### Step 2: Configure environment variables

```yaml
crowdsec:
  lapi:
    env:
      - name: AGENT_USERNAME
        valueFrom:
          secretKeyRef:
            name: my-release-crowdsieve-crowdsec-credentials
            key: username
      - name: AGENT_PASSWORD
        valueFrom:
          secretKeyRef:
            name: my-release-crowdsieve-crowdsec-credentials
            key: password
```

#### Using an existing secret for credentials

```yaml
crowdsec:
  lapi:
    credentials:
      existingSecret: 'my-agent-credentials'
      usernameKey: 'username'
      passwordKey: 'password'

    env:
      - name: AGENT_USERNAME
        valueFrom:
          secretKeyRef:
            name: my-agent-credentials
            key: username
      - name: AGENT_PASSWORD
        valueFrom:
          secretKeyRef:
            name: my-agent-credentials
            key: password
```

> **Note:** The `AGENT_USERNAME` and `AGENT_PASSWORD` environment variables are conventions supported by the official CrowdSec Docker image for configuring agent authentication credentials.

### Log Analyzers

CrowdSieve can periodically fetch logs from Grafana/Loki, apply detection rules, and push ban decisions to your CrowdSec LAPI servers.

```yaml
crowdsieve:
  analyzers:
    enabled: true

    # Define log sources
    sources:
      grafana-prod:
        type: 'loki'
        grafana_url: '${GRAFANA_URL}'
        token: '${GRAFANA_TOKEN}'
        datasource_uid: 'logs-prod'

    # Analyzer rules
    rules:
      smtp-credential-stuffing.yaml: |
        id: "smtp-credential-stuffing"
        name: "SMTP Credential Stuffing Detection"
        enabled: true
        schedule:
          interval: "3h"
          lookback: "3h"
        source:
          ref: "grafana-prod"
          query: '{app="tmail"} |= "SMTP Authentication failed"'
          max_lines: 5000
        extraction:
          format: "json"
          fields:
            source_ip: "mdc.remoteIP"
            username: "mdc.username"
        detection:
          groupby: "source_ip"
          distinct: "username"
          threshold: 6
          operator: ">="
        decision:
          type: "ban"
          duration: "24h"
          scope: "ip"
          scenario: "crowdsieve/smtp-credential-stuffing"
        targets:
          - "all"

    # Grafana credentials (creates a Secret automatically)
    grafana:
      url: 'https://grafana.example.com'
      token: 'glsa_xxx'
```

> **Note:** The `grafana` config creates a Secret and injects `GRAFANA_URL` and `GRAFANA_TOKEN` environment variables automatically. These names must match the `${GRAFANA_URL}` and `${GRAFANA_TOKEN}` placeholders used in the sources configuration.

### GeoIP Enrichment

To enable GeoIP enrichment using [DB-IP City Lite](https://db-ip.com/db/lite.php) (CC BY 4.0, no account required):

```yaml
crowdsieve:
  geoip:
    enabled: true
```

The database is downloaded automatically during pod initialization and updated on each pod restart.

### Dashboard LAPI Integration

The CrowdSieve dashboard can connect to CrowdSec LAPI servers for advanced features:

- **View active decisions**: See current bans and other decisions
- **Manual IP banning**: Create manual bans from the dashboard

#### Automatic Configuration

By default (`lapiServers.autoConfigureLocal: true`), the chart automatically configures a connection to the local CrowdSec LAPI when you have bouncers and/or machines configured:

```yaml
crowdsec:
  lapi:
    bouncers:
      - name: 'dashboard'
        key: 'my-bouncer-key' # Used for reading decisions
    machines:
      - name: 'crowdsieve'
        password: 'my-password' # Used for creating bans
```

This will automatically:

1. Configure CrowdSieve to connect to the local LAPI
2. Use the first bouncer's API key for reading decisions
3. Use the first machine's credentials for creating manual bans

#### Manual Configuration

To connect to additional or external LAPI servers:

```yaml
crowdsieve:
  lapiServers:
    autoConfigureLocal: true # Keep local LAPI connection
    servers:
      - name: 'remote-lapi'
        url: 'https://remote-lapi.example.com:8080'
        apiKey: 'bouncer-key-for-reading'
        machineId: 'crowdsieve-remote'
        password: 'machine-password'
```

> **Note:** For the dashboard to show decisions and enable manual banning, you need both a bouncer key (for reading) and machine credentials (for writing). Without machine credentials, only decision viewing is available.

### Ingress

To expose the dashboard via Ingress:

```yaml
crowdsieve:
  ingress:
    enabled: true
    className: 'nginx'
    annotations:
      cert-manager.io/cluster-issuer: 'letsencrypt-prod'
    hosts:
      - host: crowdsieve.example.com
        paths:
          - path: /
            pathType: Prefix
    tls:
      - secretName: crowdsieve-tls
        hosts:
          - crowdsieve.example.com
```

### OIDC Authentication

You can secure the dashboard with OIDC authentication. When enabled, users must authenticate via your OIDC provider (Keycloak, Auth0, Okta, etc.) to access the dashboard.

#### Basic OIDC Configuration

```yaml
crowdsieve:
  dashboard:
    oidc:
      enabled: true
      issuer: 'https://auth.example.com/realms/production'
      clientId: 'crowdsieve-dashboard'
      clientSecret: 'your-client-secret'
      session:
        secret: '32-chars-minimum-secret-here!!'
        cookieSecure: true # Set to false for HTTP (development only)
```

#### OIDC with Private Key JWT Authentication

Use `private_key_jwt` instead of `client_secret` for stronger authentication:

```yaml
crowdsieve:
  dashboard:
    oidc:
      enabled: true
      issuer: 'https://auth.example.com/realms/production'
      clientId: 'crowdsieve-dashboard'
      # No clientSecret needed - private_key_jwt is used instead
      session:
        secret: '32-chars-minimum-secret-here!!'
        cookieSecure: true
      keys:
        jwsEnabled: true # Enable private_key_jwt authentication
        jwsAlgorithm: 'RS256'
        rotationDays: 30 # Auto-rotate keys every 30 days
```

> **Note:** When `jwsEnabled: true`, `clientSecret` is **ignored** and `private_key_jwt` authentication is used instead. The provider must be configured to accept this authentication method and import CrowdSieve's public keys from `/api/jwks`.

#### OIDC with Encrypted Tokens (JWE)

Enable JWE to decrypt encrypted tokens from the provider (ID tokens and back-channel logout tokens):

```yaml
crowdsieve:
  dashboard:
    oidc:
      enabled: true
      issuer: 'https://auth.example.com/realms/production'
      clientId: 'crowdsieve-dashboard'
      clientSecret: 'your-client-secret'
      session:
        secret: '32-chars-minimum-secret-here!!'
        cookieSecure: true
      keys:
        jweEnabled: true # Enable JWE decryption
        jweAlgorithm: 'RSA-OAEP-256'
        rotationDays: 30
```

> **Note:** When JWS or JWE is enabled, keys are stored at `/app/data/jwks.json` on the PVC. This ensures keys persist across pod restarts.

#### Using Existing Secrets

For production deployments, store OIDC credentials in pre-created Kubernetes secrets:

```yaml
crowdsieve:
  dashboard:
    oidc:
      enabled: true
      issuer: 'https://auth.example.com/realms/production'
      clientId: 'crowdsieve-dashboard'
      existingSecret: 'my-oidc-credentials'
      clientSecretKey: 'client-secret' # Key in the secret
      session:
        existingSecret: 'my-session-secret'
        secretKey: 'session-secret' # Key in the secret
        cookieSecure: true
```

Create the secrets:

```bash
# OIDC client secret
kubectl create secret generic my-oidc-credentials \
  --from-literal=client-secret='your-client-secret' \
  -n security

# Session secret
kubectl create secret generic my-session-secret \
  --from-literal=session-secret='32-chars-minimum-secret-here!!' \
  -n security
```

#### Read-only users (operator groups)

By default every signed-in user can ban, unban and run analyzers. List the groups allowed to do so in `auth.operatorGroups`: everyone else gets read-only access (the Manual Ban form, the unban buttons and "Run Now" are hidden, and the write API routes answer 403).

```yaml
crowdsieve:
  dashboard:
    auth:
      operatorGroups: 'secops'
    oidc:
      enabled: true
      issuer: 'https://dex.example.com'
      clientId: 'crowdsieve-dashboard'
      groupsClaim: 'groups' # default
      scopes: 'openid email profile groups' # Dex releases groups for this scope only
```

The role is computed at sign-in from the groups claim and kept until the next sign-in; sessions opened before `operatorGroups` was set are read-only until the user signs in again. In headers mode the groups come from `auth.headers.groupsHeader` on every request. See [docs/oidc-authentication.md](../../docs/oidc-authentication.md#read-only-users-and-operator-groups).

#### OIDC Provider Configuration

##### CrowdSieve Endpoints

Replace `https://crowdsieve.example.com` with your actual dashboard URL:

| Endpoint            | URL                                                          | Description                 |
| ------------------- | ------------------------------------------------------------ | --------------------------- |
| Callback            | `https://crowdsieve.example.com/api/auth/callback/oidc`      | OAuth2 redirect after login |
| JWKS                | `https://crowdsieve.example.com/api/jwks`                    | Public keys for JWE/JWS     |
| Back-channel logout | `https://crowdsieve.example.com/api/auth/backchannel-logout` | SSO logout notification     |

##### Supported Algorithms

| Type                   | Default        | Options                                            |
| ---------------------- | -------------- | -------------------------------------------------- |
| JWS Signing            | `RS256`        | RS256, RS384, RS512, ES256, ES384, ES512, EdDSA    |
| JWE Key Encryption     | `RSA-OAEP-256` | RSA-OAEP, RSA-OAEP-256, RSA-OAEP-384, RSA-OAEP-512 |
| JWE Content Encryption | `A256GCM`      | A256GCM, A128GCM, A192GCM                          |
| RSA Key Size           | `2048` bits    | 2048, 3072, 4096                                   |

##### LemonLDAP::NG Setup Example

1. **Create a new OpenID Connect Relying Party** in the Manager:
   - Go to `OpenID Connect Relying Parties` > `Add a new Relying Party`
   - Client ID: `crowdsieve-dashboard`

2. **Configure the Relying Party** in the `Options` tab:
   | Setting | Value |
   |---------|-------|
   | Allowed redirection addresses | `https://crowdsieve.example.com/api/auth/callback/oidc` |
   | Allowed post-logout redirection addresses | `https://crowdsieve.example.com` |

3. **Configure authentication** in the `Security` tab:
   - **With client_secret:** Set authentication method to `client_secret_post` or `client_secret_basic`, and set a client secret
   - **With private_key_jwt (JWS):** Set authentication method to `private_key_jwt`, and import public key from `https://crowdsieve.example.com/api/jwks`

4. **Enable Back-channel Logout** (optional):
   - In `Logout` tab, set Back-channel logout URL: `https://crowdsieve.example.com/api/auth/backchannel-logout`

5. **Enable ID Token Encryption** (optional, requires JWE):
   - In `Security` tab, enable "Encrypt ID token"
   - Set ID token encryption algorithm: `RSA-OAEP-256`
   - Set ID token encryption content algorithm: `A256GCM`
   - Import public key from: `https://crowdsieve.example.com/api/jwks`

6. **Get the issuer URL**:
   - Issuer URL format: `https://auth.example.com` (your LemonLDAP::NG portal URL)

##### Keycloak Setup Example

1. **Create a new client** in your realm:
   - Client ID: `crowdsieve-dashboard`
   - Client Protocol: `openid-connect`
   - Access Type: `confidential`

2. **Configure URLs** in the client settings:
   | Setting | Value |
   |---------|-------|
   | Root URL | `https://crowdsieve.example.com` |
   | Valid Redirect URIs | `https://crowdsieve.example.com/api/auth/callback/oidc` |
   | Valid Post Logout Redirect URIs | `https://crowdsieve.example.com` |
   | Web Origins | `https://crowdsieve.example.com` |

3. **Configure authentication** in the Credentials tab:
   - **With client_secret:** Use "Client Id and Secret" and copy the secret
   - **With private_key_jwt (JWS):** Use "Signed JWT", import JWKS from `https://crowdsieve.example.com/api/jwks`

4. **Enable Back-channel Logout** (optional):
   - Back-channel logout URL: `https://crowdsieve.example.com/api/auth/backchannel-logout`
   - Back-channel logout session required: `ON`

5. **Enable ID Token Encryption** (optional, requires JWE):
   - Go to client > Keys tab
   - Enable "Encrypt ID token"
   - Import keys from JWKS URL: `https://crowdsieve.example.com/api/jwks`

##### Other Providers

| Provider      | Issuer URL Format                                 |
| ------------- | ------------------------------------------------- |
| LemonLDAP::NG | `https://auth.example.com`                        |
| Keycloak      | `https://keycloak.example.com/realms/{realm}`     |
| Auth0         | `https://{tenant}.auth0.com`                      |
| Okta          | `https://{domain}.okta.com`                       |
| Google        | `https://accounts.google.com`                     |
| Azure AD      | `https://login.microsoftonline.com/{tenant}/v2.0` |

> **Note:** When `session.secret` is empty, a random session secret is generated on install and reused from the existing `<release>-oidc` Secret on upgrade, so sessions survive upgrades. It is regenerated only if that Secret is deleted, or when rendering without cluster access (`helm template`, `--dry-run=client`), where `lookup` returns nothing. A `session.secret` shorter than 32 characters makes the chart fail to render, and the dashboard refuses OIDC sign-in without a valid secret. For GitOps workflows, set `session.secret` or use `session.existingSecret`.

## Accessing the Dashboard

### Via port-forward

```bash
kubectl port-forward svc/crowdsieve 3000:3000 -n security
# Open http://localhost:3000
```

### Via Ingress

If Ingress is configured, access via your configured hostname.

## Monitoring

### Health Check

```bash
kubectl exec -it deploy/crowdsieve -n security -- \
  wget -qO- http://localhost:8080/health
```

### Logs

```bash
# CrowdSieve logs
kubectl logs -l app.kubernetes.io/name=crowdsieve,app.kubernetes.io/component=proxy -n security

# CrowdSec LAPI logs
kubectl logs -l app.kubernetes.io/name=crowdsec,app.kubernetes.io/component=lapi -n security
```

## Uninstalling

```bash
helm uninstall crowdsieve -n security
```

**Note:** PVCs are not deleted automatically. To fully clean up:

```bash
kubectl delete pvc -l app.kubernetes.io/instance=crowdsieve -n security
```

## Troubleshooting

### CrowdSec not sending alerts to CrowdSieve

1. Check the Secret exists:

   ```bash
   kubectl get secret -n security | grep online-api-credentials
   ```

2. Verify the credentials in the Secret:

   ```bash
   kubectl get secret crowdsieve-online-api-credentials -n security \
     -o jsonpath='{.data.online_api_credentials\.yaml}' | base64 -d
   ```

3. Check CrowdSec LAPI logs:
   ```bash
   kubectl logs -l app.kubernetes.io/component=lapi -n security
   ```

### Dashboard answers "Forbidden: unknown host name"

Without authentication, the dashboard only accepts known host names. Add the name you use to `crowdsieve.dashboard.allowedHosts` (a list, or a string separated by commas).

### Dashboard not accessible

1. Check CrowdSieve pod status:

   ```bash
   kubectl get pods -l app.kubernetes.io/name=crowdsieve -n security
   ```

2. Check service endpoints:
   ```bash
   kubectl get endpoints crowdsieve -n security
   ```

## License

This chart is licensed under the Apache 2.0 License.
