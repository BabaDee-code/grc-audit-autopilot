# GRC Audit Autopilot

Collect audit-ready control evidence straight from the APIs of your cloud,
identity, code, HR, endpoint, ticketing, security and SaaS tools, instead of
screenshots and spreadsheets.

Each run produces timestamped, SHA-256 hashed JSON evidence, a pass/fail
result for every check, a roll-up per control for **SOC 2**, **ISO 27001:2022**
and **NIST 800-53 Rev. 5**, and Markdown, HTML and CSV reports an auditor can
read. A manifest of hashes (optionally HMAC-signed) proves the evidence was not
edited after collection.

```
$ grc-evidence run --mock --collectors okta,workday,slack
FAIL       okta.admins.mfa_enrolled       1 of 3 administrators have no active MFA factor.
FAIL       okta.policy.mfa_required       1 of 2 active allow rules let users in without a second factor.
...
FAIL       xsrc.leavers_deprovisioned     2 of 3 terminated employees still have active accounts 1+ days after leaving.

12 checks from 3 sources: 1 passed, 9 failed, 0 errors, 2 not tested or not applicable (mock mode).
Evidence written to evidence/20261219T003649Z-54b043
```

## What it covers

28 collectors, 91 checks, plus 4 cross-source correlations.

| Area | Sources | Examples of what is checked |
|---|---|---|
| Cloud | AWS, Google Cloud, Azure | Root MFA and usage, IAM user MFA, key rotation, inactive users, CloudTrail, GuardDuty, KMS rotation, encryption at rest (S3, EBS, RDS, Cloud SQL, Azure SQL TDE, storage), public buckets, audit logs, Defender plans, backups |
| Identity | Okta, Entra ID, Google Workspace | MFA policies and enrollment, Conditional Access, inactive accounts, admin MFA, privileged admin counts, password policy |
| Code | GitHub, GitLab, Dependabot | Org 2FA, branch protection or rulesets, MR approvals, secret scanning and push protection, base permissions, vulnerability SLAs |
| HR | Workday, BambooHR, Rippling | Roster completeness for joiner-leaver checks, manager assigned |
| Endpoints | Jamf, Intune, CrowdStrike Falcon | Disk encryption, OS currency, check-in recency, compliance, firewall, EDR sensor health and prevention policy |
| Change and incidents | Jira, ServiceNow, Linear | Changes approved before release, incident and security issue SLAs |
| Vulnerabilities | Wiz, Tenable, Snyk, Dependabot | Critical/high findings fixed within SLA, scan coverage |
| Logging and monitoring | Splunk, Datadog, AWS CloudTrail, GuardDuty | Log retention, alerts enabled and routed to responders |
| Collaboration | Microsoft 365, Slack | External sharing, Secure Score, 2FA, admin counts |
| Secrets and keys | HashiCorp Vault, AWS KMS | Audit devices, key rotation, disallowed auth methods |
| Training and vendors | KnowBe4, vendor review tracker (YAML/CSV) | Annual training, overdue training, vendor reviews, SOC 2 report currency, signed DPAs |

**Cross-source correlations** answer the questions screenshots cannot:

| Check | Sources | Question |
|---|---|---|
| `xsrc.leavers_deprovisioned` | HR + Okta, Entra, Google Workspace, Slack | Do people who left still have active accounts? |
| `xsrc.orphaned_accounts` | HR + identity providers | Does every active account belong to someone HR knows? |
| `xsrc.edr_coverage` | Jamf/Intune + CrowdStrike | Does every managed laptop run the EDR sensor? |
| `xsrc.new_hire_training` | HR + KnowBe4 | Did new hires finish security training within 30 days? |

Run `grc-evidence list` for every collector and check, and `grc-evidence controls`
for which checks back each framework control.

## Quick start (no cloud accounts needed)

```bash
git clone https://github.com/BabaDee-code/grc-audit-autopilot.git && cd grc-audit-autopilot
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"     # installs the `grc-evidence` command

grc-evidence run --mock                 # all 28 collectors on bundled sample data
open evidence/*/reports/summary.html    # or xdg-open on Linux
grc-evidence verify evidence/<run_id>   # prove nothing changed since collection
pytest                                  # 150+ tests, all offline
```

Mock mode reads fixtures from `src/grc_evidence/fixtures/`: a fictional
company with deliberate gaps (a leaver who still has Okta and Slack access, an
unencrypted laptop, an unapproved emergency change, and so on), so every
report has something to show. A [sample report](docs/sample-report.md) is
committed for reference.

## Running against real systems

1. Install the SDK extras you need: `pip install ".[aws]"`, `".[gcp]"`,
   `".[azure]"`, or `".[all]"`. SaaS collectors need only `requests`.
2. Create read-only credentials per source using
   [docs/permissions.md](docs/permissions.md). Secrets come from environment
   variables, never from config.
3. `cp config.example.yaml config.yaml`, enable the sources you use and set
   thresholds (inactive days, SLA days, required approvals, and so on).
4. Run:

```bash
grc-evidence run --config config.yaml                       # everything enabled in config
grc-evidence run --config config.yaml --collectors aws,okta # just these
grc-evidence run --config config.yaml --frameworks soc2     # report on one framework
grc-evidence run --config config.yaml --fail-on fail        # exit 1 on any failed check (CI gate)
```

Set `GRC_EVIDENCE_SIGNING_KEY` to HMAC-sign each run's manifest.

> **Status of live mode.** The collectors are written against each vendor's
> documented read-only APIs and SDKs, and the AWS, GitHub, BambooHR and vendor
> file paths are exercised in tests with fake clients. They have not yet been
> run against real tenants, so expect to adjust field names (Workday report
> fields especially) on first use.

## Output

```
evidence/<run_id>/
  raw/<collector>/<dataset>.json   evidence envelope: metadata + data + SHA-256 of the data
  results/check_results.json       every check: status, findings, evidence files, mapped controls
  results/control_status.json      roll-up per framework control
  results/collectors.json          what ran, when, against which account/tenant
  reports/summary.md | summary.html | checks.csv | controls.csv
  manifest.json                    size and SHA-256 of every file
  manifest.sha256                  hash of the manifest (works with `sha256sum -c`)
  manifest.sig                     HMAC-SHA256 of the manifest, when a signing key is set
```

Each evidence envelope looks like this:

```json
{
  "schema_version": "1.0",
  "metadata": {"run_id": "20261219T003649Z-54b043", "collector": "aws", "dataset": "account_summary",
               "collected_at": "2026-12-19T00:36:49Z", "mode": "live", "source": {"account_id": "111122223333"},
               "tool_version": "0.1.0", "operator": "ci-bot", "record_count": 4},
  "integrity": {"algorithm": "sha256", "data_sha256": "0b3ab377...", "canonicalization": "JSON with sorted keys..."},
  "data": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}
}
```

Statuses: `PASS`, `FAIL` (with the offending resources listed), `ERROR`
(collection or check failed, never silently passed), `N/A` (nothing to
evaluate) and `NOT_TESTED` (a control or correlation with no source in this run).

## Architecture

```
config + env  ->  CLI  ->  collectors (gather_live or fixture)  ->  @check functions
                                         |                               |
                                         +----> correlations <-----------+
                                                     |
                                     control catalog (SOC 2 / ISO / NIST)
                                                     |
                               evidence store: raw + results + reports + manifest
```

* **Collectors** (`src/grc_evidence/collectors/`) split I/O from logic:
  `gather_live()` calls the API and returns normalized datasets; `@check`
  methods are pure functions over those datasets. The saved evidence is exactly
  what the checks evaluated.
* **Correlations** (`correlations.py`) join datasets across sources.
* **Control catalog** (`controls/catalog.yaml`) maps each check to framework
  controls. It is data, so you can adapt it to your own control set; tests
  ensure every check is mapped and every control id exists.
* **Evidence store** (`evidence.py`) writes envelopes, reports and the manifest,
  and verifies runs.

More detail in [docs/architecture.md](docs/architecture.md).

## Adding a collector

Write one class with `gather_live()` and a few `@check` methods, add a fixture
and map the checks in the catalog. Third-party packages can register
collectors through the `grc_evidence.collectors` entry point. See
[docs/adding-a-collector.md](docs/adding-a-collector.md).

## CI and scheduled collection

* `.github/workflows/ci.yml` lints, runs the tests on Python 3.10 to 3.13, runs
  a full mock collection and verifies its manifest.
* `.github/workflows/collect.yml` runs a weekly live collection. It is off
  until you set the repository variable `GRC_COLLECTION_ENABLED=true`, uses
  OIDC for AWS, Google Cloud and Azure (no stored cloud keys), reads SaaS
  tokens from repository secrets, and uploads the run as a 90-day artifact.
  Use a **private** repository for live collection: evidence lists users and
  configuration details, and artifacts in public repositories can be
  downloaded by anyone signed in to GitHub.

## Control mappings disclaimer

The framework mappings are reasonable starting points written for this
project, not an official crosswalk. Your auditor and your own control
narratives decide what counts as sufficient evidence.

## License

MIT
