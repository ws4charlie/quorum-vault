# Reads `go test -json` output (argv[1]) for ci/test-db.sh: prints the counts and every skip, and exits 1 when a test was skipped for want of a database.
import json, sys, re
skips, fails, passed, db_skips = [], [], 0, []
out = {}
for line in open(sys.argv[1]):
    try:
        e = json.loads(line)
    except ValueError:
        continue
    k = (e.get("Package"), e.get("Test"))
    if e.get("Action") == "output" and e.get("Test"):
        out.setdefault(k, []).append(e.get("Output", ""))
    elif e.get("Action") == "pass" and e.get("Test"):
        passed += 1
    elif e.get("Action") == "skip" and e.get("Test"):
        why = "".join(out.get(k, [])).strip().splitlines()
        why = next((l.strip() for l in reversed(why) if "SKIP" not in l and l.strip()), "")
        skips.append((k, why))
        if re.search(r"DATABASE_URL|dbtest|QV_SIGNING_DB_URL|QV_REQUIRE_DB|make db-up", "".join(out.get(k, []))):
            db_skips.append((k, why))
    elif e.get("Action") == "fail" and e.get("Test"):
        fails.append(k)
print(f"test-db: {passed} passed, {len(fails)} failed, {len(skips)} skipped")
for k, why in skips:
    print(f"  skipped {k[0]} {k[1]}: {why}")
for k, why in db_skips:
    print(f"FAIL: {k[0]} {k[1]} was skipped for want of a database: {why}")
sys.exit(1 if db_skips else 0)
