# Architecture

```
                      +---------------------------+
 config.yaml  ---->   |  CLI (grc-evidence run)   |
 env secrets  ---->   +-------------+-------------+
                                    |
                         engine.run_collection()
                                    |
          +-------------------------+-------------------------+
          |                         |                         |
   +------v------+           +------v------+           +------v------+
   | Collector A |   ...     | Collector N |   (thread pool, one per source)
   | gather_live |           |  or fixture |
   +------+------+           +------+------+
          |  normalized datasets    |
          +------------+------------+
                       |
             @check functions (pure)            correlations.py
                       |                   (HR x identity, MDM x EDR, ...)
                       +-------------+-------------+
                                     |
                           mapping.Catalog.attach()
                         (catalog.yaml: SOC 2, ISO, NIST)
                                     |
                         +-----------v-----------+
                         |    EvidenceStore      |
                         | raw/  results/  reports/
                         | manifest.json + sha256 |
                         | (+ HMAC signature)     |
                         +-----------------------+
```

## Design choices

**Gather, then check.** Each collector separates I/O (`gather_live`) from
evaluation (`@check` methods). The datasets saved as evidence are exactly the
inputs the checks saw, so an auditor can re-derive every result from the raw
files. Mock mode swaps `gather_live` for a fixture and changes nothing else.

**Normalized datasets.** Vendor responses are reduced to the fields checks
need. This keeps evidence readable, avoids storing secrets or noise, and lets
shared logic (inactive accounts, SLA breaches, endpoint posture, HR records)
serve several vendors.

**Correlations.** Some of the most important audit questions span systems:
did leavers lose access, is every account owned by an employee, does every
laptop run EDR, did new hires finish training. `correlations.py` reads the
datasets of whichever sources ran and reports `NOT_TESTED` when a source is
missing, rather than a false pass.

**Control mapping is data.** `catalog.yaml` maps check ids to framework
controls. Roll-up rules: any failing check fails the control, errors outrank
passes, and controls with no evidence are reported as `NOT_TESTED`, which
shows coverage gaps.

**Integrity.** Every dataset is wrapped in an envelope with metadata (who,
when, where, tool version) and the SHA-256 of its canonical JSON. After the
run, every file is hashed into `manifest.json`, the manifest's hash goes into
`manifest.sha256` (compatible with `sha256sum -c`), and, if
`GRC_EVIDENCE_SIGNING_KEY` is set, an HMAC-SHA256 signature goes into
`manifest.sig`. `grc-evidence verify` re-checks all of it. For stronger
guarantees, write runs to write-once storage (S3 Object Lock, GCS retention).

**Failure isolation.** A collector that cannot authenticate turns its checks
into `ERROR` results; the rest of the run continues. A check that raises
becomes a single `ERROR` result.
