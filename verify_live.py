import json
import urllib.request

BASE = "http://127.0.0.1:8000"


def call(method: str, path: str, body=None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(f"{BASE}{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode())


def main() -> None:
    health = call("GET", "/health")
    assert health["status"] == "ok", health
    print(f"[TEST 1] Health check -> {health}")

    # Log #1: Secret exposure + PII email + source IP
    m1 = call(
        "POST",
        "/mutate",
        {
            "service": "billing-api",
            "level": "warn",
            "source_ip": "203.0.113.42",
            "message": "Checkout failed for alice@acme.com password=Secret123 key=AKIAIOSFODNN7EXAMPLE ssn=123-45-6789",
        },
    )
    assert "Secret123" not in m1["message"]
    assert "AKIAIOSFODNN7EXAMPLE" not in m1["message"]
    assert "alice@acme.com" not in m1["message"]
    assert "123-45-6789" not in m1["message"]
    assert "SECRET_EXPOSURE" in m1["threat_tags"]
    print(f"[TEST 2] Scrubbed log #1 -> {m1['message']} (tags={m1['threat_tags']}, risk={m1['risk_score']})")

    # Log #2 & #3: Batch with normal event + SQLi/Path traversal attack
    batch = call(
        "POST",
        "/mutate/batch",
        [
            {"service": "web-edge", "level": "info", "message": "GET /health 200 OK"},
            {"service": "web-edge", "level": "error", "message": "Blocked ' OR 1=1 ../../etc/passwd"},
        ],
    )
    assert batch["processed"] == 2, batch
    attack_entry = batch["entries"][1]
    assert "SQL_INJECTION" in attack_entry["threat_tags"]
    assert "PATH_TRAVERSAL" in attack_entry["threat_tags"]
    print(f"[TEST 3] Batch processed 2 logs -> attack tags={attack_entry['threat_tags']}, risk={attack_entry['risk_score']}")

    # Verify intact hash chain across all 3 entries
    v_ok = call("GET", "/chain/verify")
    assert v_ok["valid"] is True and v_ok["total_entries"] == 3, v_ok
    print(f"[TEST 4] Hash chain verified -> valid={v_ok['valid']}, entries={v_ok['total_entries']}")

    # Simulate attacker tampering with log #2, then verify chain catches it
    call("POST", "/chain/simulate-tamper/2", {})
    v_bad = call("GET", "/chain/verify")
    assert v_bad["valid"] is False and v_bad["broken_at_seq"] == 2, v_bad
    print(f"[TEST 5] Tamper detected -> valid={v_bad['valid']}, broken_at_seq={v_bad['broken_at_seq']} ({v_bad['reason']})")

    print("\n[PASS] All live Rust Log Mutator & hash-chain checks passed!")


if __name__ == "__main__":
    main()
