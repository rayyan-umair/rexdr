<!--
  rexdr - Documentation
  deployment.md - Installing, upgrading and operating REXDR

  Author  : Rayyan Umair
  Date    : 2026-12-08
  Updated : 2026-12-30 - scripts/up.sh; diagnostics; hosted organisations' own
            zones and servers.
  Updated : 2026-12-13 - The setup wizard, and how it relates to .env and Helm.
  Updated : 2026-12-09 - Helm /config values; the sample organisation.
  Purpose : Docker Compose and Helm installation, upgrading from v1,
            backups, and day-two operations.
  Contact : rayyanxumair@gmail.com
  GitHub  : github.com/rayyan-umair/rexdr

  --- Part of the REXDR v2 platform. ---
-->

# Deployment

## Docker Compose (single host)

**Host:** a Linux host with Docker Engine 25 or later and Compose 2.24 or later. 4 vCPU, 8 GB RAM and 20 GB of free disk is a sensible starting point for a few hundred endpoints. If you capture packets, give the host a network interface on a SPAN or mirror port.

```bash
git clone https://github.com/rayyan-umair/rexdr.git && cd rexdr
sudo apt install python3-cryptography      # needed by the secrets script only

bash scripts/up.sh --check                 # what this machine still needs, if anything
bash scripts/up.sh --hostname rexdr.example.com
sudo bash scripts/harden_host.sh           # firewall: only 80/443 from outside
docker compose exec gateway cat /data/bootstrap-admin.txt
```

`up.sh` checks the machine, writes `.env` and a self-signed certificate for that name, builds every image, starts the services and waits until all are healthy. Every step can be repeated: it keeps existing secrets, settings and data.

Sign in at `https://<host>/` as `admin`. Change the password and enrol MFA. Then:

1. **Setup.** Connect REXDR to the organisation (next section).
2. **Administration → People.** Add your team, or turn on SSO (see [security.md](security.md)).
3. **Controls.** Mark any controls that don't apply to you as not applicable, with a reason. These decisions feed the Statement of Applicability.
4. **Attestations.** Assign owners and upload the first round of evidence.
5. **Risk register → Assets.** Record values for your crown-jewel assets, so loss estimates reflect them.

### The setup wizard

**Setup** in the console (administrators of the provider organisation only) collects everything that used to be typed into `.env` and the YAML files, as named fields with help text:

| Step | What it needs from the organisation | Its live test |
|---|---|---|
| Organisation | Name, currency, frameworks, the console's address | Checked on save |
| Network zones | Each segment's address range and what lives there | Ranges are valid and do not overlap |
| Traffic capture | The network card on the mirror (SPAN) port | Live packets per second on every card |
| Windows and Active Directory | Domain, a read-only service account, the servers to read | WinRM to each server reads its Security log; LDAP(S) bind on a domain controller |
| Device discovery | How often and how gently to scan | Checked on save |
| Cloud services | Entra ID app, AWS read-only keys, the Kubernetes audit token | Sign-in and one read against each |
| Threat intelligence | NVD and abuse.ch keys, MISP or OpenCTI | Each feed answers |
| AI assistant | Provider, key, model, address | Lists the models the key can use, then asks one question |
| Single sign-on | OIDC issuer, client, group-to-role map | The issuer's discovery document |
| Alerts and tickets | Teams, Slack, email, Jira, ServiceNow, webhooks | A test message per channel |
| Detection validation | The lab-only account | Checked on save |

How it behaves:

- **Draft, test, apply.** Each step saves to a draft. **Test connection** uses the values on screen against the real systems, before anything changes. **Apply** writes the settings to the `rexdr_settings` volume, records a `configuration_change` in the evidence vault (ISO 27001 A.8.9) and restarts only the services that read what changed. They are back within about thirty seconds; the page follows them.
- **Secrets are write-only.** The console learns only whether a secret is stored. Files are written with mode 600, and the setup service is the only one that can write the volume; every other service mounts it read-only.
- **Each service gets only its own settings.** The domain service account never reaches the validation service, and the lab account never reaches the Windows collectors.
- **`.env` still works.** Values already in `.env` appear in the wizard marked *from .env*. Where both are set, the wizard's applied value wins. To go back to `.env` only, remove the `rexdr_settings` volume.
- **A failed test does not block Apply.** A firewall rule may still be on its way. Missing required fields do block it.
- **The setup files are not in `/config`.** Zones and targets written by the wizard live in `/settings`, and the services switch to them automatically. Files you keep in `config/` are used only until the first Apply.

### Volumes

| Volume | Holds | Back up |
|---|---|---|
| `rexdr_data` | Every service's DuckDB file | Daily |
| `rexdr_archive` | Parquet telemetry older than `DB_RETENTION_DAYS` | Weekly |
| `rexdr_cases` | Response case files | Daily |
| `rexdr_keys` | The vault's signing key | **Once, offline.** Losing it does not lose evidence, but it ends the key's checkpoint series. |
| `rexdr_anchors` | Signed checkpoint copies | Ship to write-once storage continuously |
| `rexdr_settings` | The setup wizard's applied settings (secrets included, mode 600) | Daily, encrypted |

Each DuckDB file has a single writer. For a consistent backup, either stop the service briefly or copy the file and its `.wal` together.

### Retention

High-volume telemetry moves from DuckDB to Parquet in `rexdr_archive` once a day, after `DB_RETENTION_DAYS` (30 by default). The tables involved are raw and normalized events, flows, DNS queries, AD snapshots and scan history. The intelligence service's retro-hunt reads those archives.

Evidence, cases, risks and control results are never archived or deleted.

## Kubernetes (Helm)

> **Experimental.** CI lints the chart and dry-runs an install, but it has not run a working cluster. The capture engines (network flow, DNS, device discovery) start on the sensor nodes, but the other services cannot reach them yet, and live updates in the console are not routed. Use Docker Compose for anything you depend on.

```bash
python3 scripts/generate_secrets.py --k8s | kubectl apply -n rexdr -f -
kubectl -n rexdr create secret tls rexdr-tls --cert=fullchain.pem --key=privkey.pem
helm install rexdr deploy/helm/rexdr -n rexdr \
  --set ingress.host=rexdr.example.com \
  --set env.ORGANISATION_NAME="Northwind Credit Union"
```

- Each service is a single-replica Deployment with its own PersistentVolumeClaim. DuckDB allows one writer, so **don't scale stateful services past one replica**. The frontend is stateless and runs two replicas.
- The ingress forwards authentication to the gateway, the same way nginx does in Compose.
- Capture engines (network flow, DNS, asset discovery) need host networking. Set `sensors.enabled=true` and label the sensor nodes with `rexdr.io/sensor=true`. They run as a DaemonSet on those nodes only.
- The vault's key lives on its own PVC (`keys: true`). Snapshot it, and keep the snapshot out of the cluster.
- **No setup wizard on Kubernetes.** A cluster is configured from Helm values, so changes go through your usual review and GitOps flow. The wizard's page says so if opened.
- **Configuration.** Every pod mounts `/config` read-only from the `rexdr-config` ConfigMap. It holds the shipped Sigma rules, playbooks and validation tests, plus your own files, passed in as values. Pods restart when the ConfigMap changes.

```bash
helm upgrade rexdr deploy/helm/rexdr -n rexdr --reuse-values \
  --set-file config.targets=config/targets.yaml \
  --set-file config.zones=config/zones.yaml
# also: config.tenants (MSSP organisations), config.validationLab (emulation lab)
```

## A sample organisation for test and demo environments

A new installation has nothing connected, so every page starts empty. To see the platform working before you connect anything, create the **sample** organisation (Northwind Credit Union, a fictional firm):

```bash
docker compose --profile sample up -d sample-world
python3 scripts/seed_sample_data.py --url https://<host> --insecure
```

The script needs the provider admin's credentials. It reads them from `.rexdr-smoke.json` (written by `scripts/smoke_test.py`), or you can pass `--admin-password` and `--admin-totp-secret`. It writes the `sample` entry to `config/tenants.yaml`, creates the user `sample-grc`, and prints its password. Sign in with Organisation ID `sample`.

- Engine data comes from `sample-world`, inside the example network the script writes to `config/tenants/sample/`. Most controls pass. A handful fail for believable reasons: two unknown hosts, three critical CVEs past SLA, a silent log source, an unreviewed privileged-group change, MFA registration at 96.4%, and two detections that didn't fire in validation.
- Everything the script records is sealed in the vault under the `sample` tenant. Your own organisation's data and evidence chain are never touched.
- The provider's own pages (Detections, Response, Assistant, Setup) are not part of a hosted organisation, so the sample user does not see them.
- **Any hosted organisation** has its own zones and servers in `config/tenants/<organisation id>/zones.yaml` and `targets.yaml`. Its control tests read those, never the provider's.
- **To remove it,** delete the `sample` entry from `config/tenants.yaml` and the folder `config/tenants/sample`, and stop `sample-world`. Its records stay in the vault, as all evidence does.

## Upgrading from v1

v2 reads the v1 engines' data files as they are. Its own services start with empty databases.

1. Back up the v1 `rexdr_data` volume.
2. Run `bash scripts/up.sh --hostname <name>`. It creates the secrets v1 did not have, then builds and starts v2.
3. Sign in and check **Administration → Services**.
4. **Auto-containment is gone.** v1's `AUTO_CONTAIN_CRITICAL` and `AUTO_CONTAIN_HIGH` settings are replaced by approvals. For chains at or above `APPROVAL_MIN_SEVERITY` (`high` by default), containment actions now wait for a responder to approve them. Requests expire after `APPROVAL_TTL_HOURS`. Only the non-destructive actions in `SAFE_ACTIONS` (an administrator alert and a log entry) run straight away. Containment is never on that list.
5. **Every API needs a session.** v1 API URLs that scripts called directly now return 401. Give those scripts a service account and a Bearer token, or call them through the gateway.

## Updating

```bash
scripts/verify_release.sh 2.0.1        # check signatures and SBOM before deploying
git pull && bash scripts/up.sh
```

Each service creates any missing tables when it starts. The vault's record format is versioned through the checkpoint message (`…|v1|…`), so a future format change can't silently reinterpret old evidence.

## Health

- `GET /health` on any service returns its status. nginx's own `/health` needs no session.
- **Administration → Services** shows each service's version, status and uptime.
- `/health` of the Windows, flow, DNS and identity engines has a `collector` entry. An engine whose collector stopped keeps retrying (every 5 seconds at first, then every 5 minutes), and its page in the console says why no data arrives.
- `python3 scripts/diagnostics.py` writes container states and recent logs to one file, with every secret this installation uses removed.
- If an engine is down, `engine_health` fails, and the controls that depend on it become *at risk*. A broken platform can't look compliant.
