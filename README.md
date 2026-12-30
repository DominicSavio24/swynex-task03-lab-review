# Task 03: Review intentionally vulnerable lab (simulated practice audit)

## Run
Python 3, standard library only: `python run_tests.py`

## Workflow
`input/practice-data.csv` (unchanged) + `baseline/log_analysis.csv` (Task 2 output)
-> `review_lab.py` -> `output/defensive_findings.csv`
`run_tests.py` also writes `output/validation-results.csv` and `evidence/*.log`.

## Method and assumptions
- Work was done locally on the supplied synthetic data. No system was scanned, accessed or attacked.
- Events are grouped by asset and event type. The two Task 2 likely false positives (EVENT-0010, EVENT-0015) are excluded.
- Risk is the highest severity among the grouped events.
- Allowed severity: low, medium, high. Decision: allow, deny, review. Event type: access_denied, configuration_change, login. These come from values seen in the data.
- Recommendations are general good practice, not proof of a specific misconfiguration.

## Findings (all "To verify")
| ID | Asset | Area | Risk | Events |
|---|---|---|---|---|
| F01 | LAB-01 | Access control | high | EVENT-0017; EVENT-0021; EVENT-0024 |
| F02 | LAB-01 | Authentication | high | EVENT-0014 |
| F03 | LAB-01 | Change control | high | EVENT-0003; EVENT-0016; EVENT-0019; EVENT-0023 |
| F04 | LAB-02 | Access control | high | EVENT-0001; EVENT-0002; EVENT-0009; EVENT-0013 |
| F05 | LAB-02 | Authentication | high | EVENT-0004; EVENT-0018; EVENT-0020 |
| F06 | LAB-02 | Change control | high | EVENT-0022 |
| F07 | LAB-03 | Authentication | high | EVENT-0005 |
| F08 | LAB-03 | Change control | high | EVENT-0006; EVENT-0007; EVENT-0008; EVENT-0012 |
| F09 | LAB-03 | Access control | low | EVENT-0011 |

Full recommendations and verification steps are in `output/defensive_findings.csv`.

## Limitations
- The data has no configuration values (ports, versions, password policy), so no vulnerability is confirmed.
- No timestamps or source addresses, so attack patterns cannot be assessed.
- Recommended fixes have not been applied or tested.
- Files in `tests/` each add one synthetic row (EVENT-9002, EVENT-9003) for testing only.
