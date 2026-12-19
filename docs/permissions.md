# Least-privilege access per source

Every collector only reads. Give each one its own credential with the smallest
scope below, store secrets in your CI secret store (never in `config.yaml`),
and prefer short-lived federated credentials (OIDC) over long-lived keys where
the platform supports it.

| Source | Credential | Minimum permissions | Environment variables |
|---|---|---|---|
| AWS | IAM role assumed via OIDC from CI, or an SSO profile | Custom policy in [`policies/aws-readonly-policy.json`](policies/aws-readonly-policy.json). AWS-managed `SecurityAudit` also works but grants far more. | Standard boto3 chain (`AWS_PROFILE`, OIDC role, or keys) |
| Google Cloud | Service account via Workload Identity Federation | Custom role with `resourcemanager.projects.getIamPolicy`, `iam.serviceAccounts.list`, `iam.serviceAccountKeys.list`, `storage.buckets.list`, `storage.buckets.getIamPolicy`, `cloudsql.instances.list`. Predefined `roles/viewer` also works but grants more. | `GOOGLE_APPLICATION_CREDENTIALS` or ADC |
| Azure | App registration with a federated credential | Built-in **Reader** and **Security Reader** on the subscription | `AZURE_SUBSCRIPTION_ID`, `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` (+ `AZURE_CLIENT_SECRET` if not federated) |
| Entra ID, Intune, Microsoft 365 | Same app registration, Microsoft Graph **application** permissions with admin consent | Entra: `Policy.Read.All`, `AuditLog.Read.All`, `UserAuthenticationMethod.Read.All`, `User.Read.All`, `RoleManagement.Read.Directory`. Intune: `DeviceManagementManagedDevices.Read.All`. M365: `SharePointTenantSettings.Read.All`, `SecurityEvents.Read.All` | As Azure |
| Okta | OAuth service app (preferred) or API token of a **Read-only Administrator** | Scopes `okta.users.read`, `okta.policies.read`, `okta.roles.read`, `okta.factors.read` | `OKTA_DOMAIN`, `OKTA_API_TOKEN` |
| Google Workspace | Service account with domain-wide delegation | Scope `https://www.googleapis.com/auth/admin.directory.user.readonly`, impersonating a read-only admin | `GOOGLE_APPLICATION_CREDENTIALS`, `GWS_ADMIN_EMAIL` |
| GitHub, Dependabot | GitHub App (preferred) or fine-grained token | Repository: Administration (read), Metadata (read), Secret scanning alerts (read), Dependabot alerts (read). Organization: Administration (read), Members (read) | `GITHUB_TOKEN` |
| GitLab | Group access token | `read_api`. Reporter covers most reads; reading protected branch and approval settings may need Maintainer, depending on tier and version | `GITLAB_TOKEN`, `GITLAB_URL` |
| Workday | Integration System User | View-only access to the custom report's data sources, report shared with the ISU | `WORKDAY_USERNAME`, `WORKDAY_PASSWORD` |
| BambooHR | API key of a dedicated user | Read access to the listed employee fields, including terminated employees | `BAMBOOHR_API_KEY` |
| Rippling | API token | `employees:read` (include terminated) | `RIPPLING_API_TOKEN` |
| Jamf Pro | API client (OAuth client credentials) | API role with **Read Computers** | `JAMF_URL`, `JAMF_CLIENT_ID`, `JAMF_CLIENT_SECRET` |
| CrowdStrike Falcon | API client | **Hosts: Read** | `FALCON_CLIENT_ID`, `FALCON_CLIENT_SECRET` |
| Jira Cloud | Atlassian API token of a service account | **Browse Projects** on the change and incident projects | `JIRA_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN` |
| ServiceNow | Service account | Read ACLs on `change_request` and `incident` (the `itil` role, or a custom read-only role) | `SERVICENOW_INSTANCE`, `SERVICENOW_USERNAME`, `SERVICENOW_PASSWORD` |
| Linear | API key of a service user | Read access to the teams that use the security label | `LINEAR_API_KEY` |
| Wiz | Service account | `read:issues` | `WIZ_CLIENT_ID`, `WIZ_CLIENT_SECRET`, `WIZ_API_URL` |
| Tenable VM | API keys of a dedicated user | **Basic** role, CAN VIEW on the relevant asset access groups | `TENABLE_ACCESS_KEY`, `TENABLE_SECRET_KEY` |
| Snyk | Service account token | **Org Collaborator** or a custom read-only org role | `SNYK_TOKEN` |
| Splunk | Authentication token | A role that can list indexes and saved searches in scope (no `edit_*` capabilities) | `SPLUNK_URL`, `SPLUNK_TOKEN` |
| Datadog | API key + application key | Application key scoped to `logs_read_config` and `monitors_read` | `DD_API_KEY`, `DD_APP_KEY` |
| Slack | User token of a workspace admin (has_2fa is admin-only) | `users:read`, `users:read.email`, `team:read` | `SLACK_TOKEN` |
| HashiCorp Vault | Token from an AppRole or JWT (CI) auth role | Policy in [`policies/vault-readonly-policy.hcl`](policies/vault-readonly-policy.hcl) | `VAULT_ADDR`, `VAULT_TOKEN`, `VAULT_NAMESPACE` |
| KnowBe4 | Reporting API key | Reporting API (read-only by design) | `KNOWBE4_API_KEY` |
| Vendor tracker | None: reads a local YAML/CSV file | Read access to the file | none |

## Handling the evidence itself

Collected evidence contains user lists, emails and configuration details.
Treat each run directory as confidential: store it in a restricted bucket
(for example S3 with Object Lock in compliance mode, or GCS with a retention
policy) and keep it out of git, which the provided `.gitignore` does.
