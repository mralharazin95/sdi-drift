Vendored copies from Cloudflare's security-audit-skill, pinned at commit
c1c8a8c1471069fb0e188eeaff69b8e8db6564a8 (https://github.com/cloudflare/security-audit-skill), MIT license (see LICENSE in this directory).

These files are used ONLY to validate SDI-Drift's optional compatibility exports (bench/compat): SDI-Drift exports its own findings and coverage
ledger into the pinned formats and runs these unmodified upstream validators on the result. They are not part of the SDI-Drift engine, which is an
independent native implementation. Do not edit the vendored files; update them only by re-pinning to a newer upstream commit and recording it here
and in docs/remediation/CLOUDFLARE_PARITY.md.
