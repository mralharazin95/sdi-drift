# ADR 0005: Standards registry, requirement statuses, SARIF export, extra adapters

Status: accepted (Stage 4)

Decisions
- Standards data carries provenance (official URL, version, retrieval date, mapping method, limitations). Listing a standard is not a support claim; `used_in_code` says what is mapped.
- OWASP 2025 tags are additive. The 2021 key is kept so existing reports and baselines stay comparable.
- A CWE tag is a weakness label. It cannot mark a requirement as passed. Requirement status needs evidence references; no compliance percentage is computed anywhere.
- SARIF export records tool failure as executionSuccessful=false plus a notification. `sdi_verdict` is carried in properties; only `confirmed` means reproduced.
- Hadolint and Trivy parsers are experimental: written from documented formats, tested on hand-written synthetic fixtures, never run against the real binaries here.

Limitations
- ASVS 5.0.0, API Top 10, LLM Top 10, WSTG, MASVS, SSDF, AI RMF, SLSA are registered but not mapped.
- No CVSS 4.0 calculation. `security-severity` in SARIF is a coarse bucket, not CVSS.
- CodeQL and Checkov adapters are not implemented.
- SARIF output was checked against our own expectations, not validated with the OASIS JSON schema.
