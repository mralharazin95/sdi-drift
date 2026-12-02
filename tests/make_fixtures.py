"""Generate the tiny SARIF fixtures used by the tests (run once; output is committed)."""
import json, os

HERE = os.path.join(os.path.dirname(__file__), "fixtures")

def rule(rid, cwe):
    return {"id": rid, "properties": {"tags": [f"external/cwe/cwe-{cwe}"]}}

RULES = [rule("sql-injection", 89), rule("hardcoded-secret", 798), rule("missing-authz", 862)]

def res(rid, uri, snippet, level="error"):
    return {"ruleId": rid, "level": level, "locations": [{"physicalLocation": {
        "artifactLocation": {"uri": uri}, "region": {"snippet": {"text": snippet}}}}]}

def sarif(results, rules=RULES, version="1.0", ok=True):
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "demo-scan", "version": version, "rules": rules}},
        "invocations": [{"executionSuccessful": ok}], "results": results}]}

SECRET = res("hardcoded-secret", "app/config.py", "API_KEY = 'abc123'")
SQLI = res("sql-injection", "app/db.py", "cur.execute('SELECT ' + uid)")
AUTHZ = res("missing-authz", "app/api.py", "def delete_user(id):")

files = {
    "01_clean.sarif": sarif([]),
    "02_secret_added.sarif": sarif([SECRET]),
    "03_sqli_added.sarif": sarif([SECRET, SQLI]),
    "04_sqli_fixed.sarif": sarif([SECRET]),
    "05_sqli_back.sarif": sarif([SECRET, SQLI]),
    # same code, but the scan crashed: findings "disappear" without being fixed
    "06_scan_failed.sarif": sarif([], ok=False),
    # same code, scanner upgraded and a rule dropped
    "07_ruleset_changed.sarif": sarif([SECRET], rules=RULES[:2], version="2.0"),
}
for name, doc in files.items():
    with open(os.path.join(HERE, name), "w") as f:
        json.dump(doc, f, indent=1)
print("wrote", len(files), "fixtures")
