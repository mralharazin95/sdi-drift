"""Default weights, taken from the Security Drift Index reference implementation
(mralharazin95/security-drift-research, sdi.py, MIT). Override with --weights."""
from typing import Dict

FINTECH_DEFAULT_WEIGHTS: Dict[str, float] = {
    # Cryptography
    "CWE-327": 3.0,   # Use of broken/risky crypto
    "CWE-329": 3.0,   # Nonce/IV reuse
    "CWE-798": 4.0,   # Hardcoded credentials
    "CWE-310": 2.5,   # General crypto issues
    "CWE-312": 2.5,   # Cleartext storage of sensitive info

    # Authentication & session
    "CWE-287": 3.5,   # Improper authentication
    "CWE-307": 2.5,   # Improper restriction of auth attempts
    "CWE-384": 2.5,   # Session fixation
    "CWE-613": 2.0,   # Insufficient session expiration
    "CWE-294": 3.0,   # Replay
    "CWE-345": 3.0,   # Insufficient verification of authenticity
    "CWE-347": 3.0,   # Improper signature verification

    # Authorization
    "CWE-285": 3.0,   # Improper authorization
    "CWE-862": 3.5,   # Missing authorization
    "CWE-863": 3.5,   # Incorrect authorization
    "CWE-269": 3.5,   # Improper privilege management
    "CWE-639": 3.0,   # Authorization bypass through user-controlled key

    # Injection / input
    "CWE-89":  3.0,   # SQL Injection
    "CWE-79":  2.5,   # XSS
    "CWE-78":  3.5,   # OS command injection
    "CWE-20":  1.5,   # Improper input validation
    "CWE-22":  2.5,   # Path traversal
    "CWE-434": 3.0,   # Unrestricted file upload
    "CWE-918": 3.0,   # SSRF

    # Business logic & race conditions
    "CWE-840": 2.5,   # Business logic errors
    "CWE-841": 2.5,   # Improper enforcement of behavioral workflow
    "CWE-362": 2.5,   # Race condition

    # Information exposure
    "CWE-200": 1.5,   # Information exposure
    "CWE-209": 1.5,   # Through error message
    "CWE-532": 1.5,   # Through log files
    "CWE-208": 2.0,   # Through timing discrepancy
    "CWE-203": 1.5,   # Observable discrepancy

    # Resource / DoS
    "CWE-400": 1.5,   # Uncontrolled resource consumption
    "CWE-770": 1.5,   # Allocation without limits
    "CWE-693": 1.5,   # Protection mechanism failure
    "CWE-732": 2.0,   # Incorrect permission assignment

    # Logging
    "CWE-117": 1.5,   # Log injection
    "CWE-778": 1.0,   # Insufficient logging

    # Catch-all for unmapped findings
    "_UNKNOWN_": 1.0,
}


# ---------------------------------------------------------------------------
# Severity multipliers.
#
# When a SAST tool reports a severity for a finding, we apply a
# multiplicative factor on top of the CWE weight. A finding without
# a severity falls back to MEDIUM.
# ---------------------------------------------------------------------------

SEVERITY_MULTIPLIERS: Dict[str, float] = {
    "CRITICAL": 2.0,
    "HIGH":     1.5,
    "MEDIUM":   1.0,
    "LOW":      0.5,
    "INFO":     0.2,
}
