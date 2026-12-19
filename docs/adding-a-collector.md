# Adding a collector

A collector is one Python class. It turns a vendor API into normalized
datasets, and declares checks as pure functions over those datasets.

## 1. Write the class

Create `src/grc_evidence/collectors/acme_sso.py`:

```python
from typing import Any

from ..http import RestClient
from ..models import Outcome, from_findings
from ..registry import register
from .base import Collector, check


@register
class AcmeSsoCollector(Collector):
    name = "acme_sso"                     # used on the CLI, in config and in check ids
    display_name = "Acme SSO"
    category = "identity"
    description = "MFA enrollment for Acme SSO users."
    env_vars = ("ACME_TOKEN",)

    def gather_live(self) -> dict[str, Any]:
        client = RestClient("https://api.acme.example", headers={"Authorization": f"Bearer {self.env('ACME_TOKEN')}"})
        self.context = {"tenant": self.required_setting("tenant")}   # saved in every evidence file
        users = [
            {"email": u["email"], "mfa": bool(u["factors"])}             # normalize: keep only what checks need
            for u in client.paginate("/v1/users")
        ]
        return {"users": users}                                       # each key becomes raw/acme_sso/<key>.json

    @check("acme_sso.users.mfa", "Acme SSO users enrolled in MFA", ["users"], "high")
    def mfa(self, d) -> Outcome:
        findings = [{"user": u["email"]} for u in d["users"] if not u["mfa"]]
        return from_findings(findings, len(d["users"]), "users", "have no MFA factor")
```

Rules of thumb:

* **Read only.** Never call an endpoint that changes state.
* **Normalize in `gather_live`.** Checks should not know vendor field names, so
  the same check logic works on fixtures and on live data.
* **Checks are pure.** No network calls inside a check. Use `self.now` for any
  age calculation, never `datetime.now()`, so tests are deterministic.
* **Make thresholds settings.** Read them with `self.setting("inactive_days", 90)`.

## 2. Register it

Add the module name to `BUILTIN_MODULES` in `registry.py`. A collector that
lives in another package can instead declare an entry point:

```toml
[project.entry-points."grc_evidence.collectors"]
acme_sso = "my_package.acme_sso:AcmeSsoCollector"
```

## 3. Add a fixture

Create `src/grc_evidence/fixtures/acme_sso.json` with the same datasets
`gather_live` returns. Include at least one passing and one failing record.

```json
{
  "_meta": {"as_of": "2026-12-15T00:00:00Z", "description": "Sample data", "context": {"tenant": "example"}},
  "datasets": {"users": [{"email": "a@example.com", "mfa": true}, {"email": "b@example.com", "mfa": false}]}
}
```

## 4. Map it to controls

Add each new check id under `checks:` in `src/grc_evidence/controls/catalog.yaml`
with SOC 2, ISO 27001 and NIST 800-53 control ids. The test suite fails if a
check is unmapped or maps to a control id the catalog does not define.

## 5. Test it

The parametrized tests in `tests/test_collectors_mock.py` pick up the new
collector automatically. Add targeted tests for edge cases in
`tests/test_checks.py`, then run `pytest`.
