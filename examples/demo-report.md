### Security drift (sdi-drift)

| Step | Snapshot | SDI | Cumulative | New | Gone | Reintroduced | Comparable |
|---|---|---|---|---|---|---|---|
| 1 | `02_secret_added.sarif` | +6.00 | +6.00 | 1 | 0 | 0 | yes |
| 2 | `03_sqli_added.sarif` | +4.50 | +10.50 | 1 | 0 | 0 | yes |
| 3 | `04_sqli_fixed.sarif` | -4.50 | +6.00 | 0 | 1 | 0 | yes |
| 4 | `05_sqli_back.sarif` | +4.50 | +10.50 | 0 | 0 | 1 | yes |

Peak drift +10.50. Gross regression 15.00. Reintroduced findings: 1. Disappearances not credited (scan not comparable): 0.
