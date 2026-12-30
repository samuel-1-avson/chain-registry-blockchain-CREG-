"""TEST FIXTURE: a synthetic scanner bundle in the required format. The hashes are
sha256("creg-test-N"), not real threat data. Never use it on a real network."""
import hashlib, json, os
h = lambda s: hashlib.sha256(s.encode()).hexdigest()
os.makedirs("$HOME_DIR/scanner", exist_ok=True)
json.dump({"schema": "creg-threat-db-v1", "source": "https://mb-api.abuse.ch/api/v1/", "source_response_sha256": h("test"), "built_at": "TEST FIXTURE",
  "entries": {h(f"creg-test-{i}"): {"label": f"TEST {i}", "threat_level": 1, "source": "test-fixture"} for i in range(120)}}, open("$HOME_DIR/scanner/known_malicious_hashes.json", "w"))
json.dump({"epoch": "osv-test", "schema": "creg-osv-snapshot-v1", "source": "https://api.osv.dev/v1/query", "built_at": "TEST FIXTURE", "entries": {"npm:creg-test@1.0.0": []}}, open("$HOME_DIR/scanner/osv_snapshot.json", "w"))
