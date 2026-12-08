# Swynex | Authorized Inventory Lab

**A small, reproducible defensive data-processing project** that validates synthetic alert records, enforces an explicit asset allowlist, and produces an enriched inventory with test evidence.

![Conceptual lab scope diagram](assets/lab-topology.svg)

![Inventory processing pipeline](assets/inventory-pipeline.svg)

> **Scope note:** This is a conceptual training exercise—not a deployed network or set of virtual machines. All alerts, host details, IP addresses, names, and ownership records are synthetic. The project does not connect to, scan, or collect data from real systems.

## Project highlights

- Validates required CSV columns, non-empty values, `ALERT-####` identifiers, UTC timestamps, and authorized asset IDs.
- Aggregates 24 synthetic alerts across three in-scope assets.
- Enriches each asset with clearly labeled fictional CMDB-style metadata.
- Records an out-of-scope boundary example without processing or accessing an external system.
- Exercises normal input, empty input, and unauthorized-asset rejection.
- Uses only the Python standard library; no third-party packages are required.

## Lab scope

The logical inventory boundary is `10.10.1.0/24`, with three fictional assets:

| Asset | Example role | Synthetic IP | Alerts | High severity |
| --- | --- | --- | ---: | ---: |
| `LAB-01` | Application and authentication host | `10.10.1.11` | 9 | 3 |
| `LAB-02` | Gateway and policy enforcer | `10.10.1.12` | 7 | 2 |
| `LAB-03` | Internal workstation | `10.10.1.13` | 8 | 1 |

`EXT-99` is a synthetic out-of-scope boundary record included in the output for demonstration. It is not a real host and is never accessed by the script.

## Run it

Requires Python 3. Run these commands from the project directory:

```bash
python build_inventory.py
```

The script reads `practice-data.csv`, runs its validation checks, and writes:

- `inventory.csv` — grouped asset inventory with synthetic metadata.
- `validation_results.csv` — expected/observed outcomes and evidence for tests `T01`–`T03`.

Expected console output:

```text
T01, T02, T03 PASSED. Files 'inventory.csv' and 'validation_results.csv' created.
```

## Validation

| Test | Scenario | Expected behavior | Result |
| --- | --- | --- | --- |
| `T01` | Valid 24-row dataset | Reconcile three authorized assets, 24 alerts, and 6 high-severity alerts | PASS |
| `T02` | Empty dataset | Raise a clear validation error | PASS |
| `T03` | Unauthorized asset | Reject the input with a constraint violation | PASS |

## Project files

| File | Purpose |
| --- | --- |
| `build_inventory.py` | Input validation, aggregation, metadata enrichment, and embedded checks |
| `practice-data.csv` | Synthetic sample alert data |
| `data-dictionary.csv` | Input field descriptions and examples |
| `inventory.csv` | Generated inventory output |
| `validation_results.csv` | Generated validation evidence |
| `validation-template.csv` | Blank validation-results template |
| `assets/lab-topology.svg` | Conceptual scope diagram |
| `assets/inventory-pipeline.svg` | Processing workflow diagram |

## Data handling notes

- `alert_id` values are treated as text to preserve their identifiers.
- Synthetic hostnames, IP addresses, roles, and owner names are illustrative metadata; they are not discovered from a live CMDB.
- The sample represents a 24-hour synthetic observation window from `2026-01-01T08:00:00Z` to `2026-01-02T07:00:00Z`.
- This project demonstrates input validation and inventory reporting, not a production security-monitoring system.
