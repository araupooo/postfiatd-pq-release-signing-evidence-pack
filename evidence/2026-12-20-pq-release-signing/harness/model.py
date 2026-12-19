#!/usr/bin/env python3
"""Offline deterministic model: PQ release-signing sizing/policy.

FIPS 204 ML-DSA: 44 pk1312 sk2560 sig2420; 65 pk1952 sk4032 sig3309;
87 pk2592 sk4896 sig4627. FIPS 205 SLH-DSA: 128s pk32 sk64 sig7856;
128f sig17088; 192s pk48 sig16224; 256s pk64 sig29792; 256f sig49856.
Classical Ed25519 sig 64, pk 32.
"""
import json
import sys

MLDSA = {"ML-DSA-44": (1312, 2560, 2420), "ML-DSA-65": (1952, 4032, 3309),
         "ML-DSA-87": (2592, 4896, 4627)}
SLHDSA = {"SLH-DSA-128s": (32, 64, 7856), "SLH-DSA-128f": (32, 64, 17088),
          "SLH-DSA-192s": (48, 96, 16224), "SLH-DSA-256s": (64, 128, 29792),
          "SLH-DSA-256f": (64, 128, 49856)}
KNOWN = set(MLDSA) | set(SLHDSA) | {"Ed25519"}
MAX_SIG_BLOB = 65536


def run_cases():
    cases = []

    def record(name, expected, actual):
        cases.append({"case": name, "expected": expected,
                      "actual": actual, "pass": expected == actual})

    record("mldsa_sizing",
           {"ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627},
           {k: v[2] for k, v in MLDSA.items()})
    record("slhdsa_sizing",
           {"SLH-DSA-128s": 7856, "SLH-DSA-256f": 49856},
           {"SLH-DSA-128s": SLHDSA["SLH-DSA-128s"][2],
            "SLH-DSA-256f": SLHDSA["SLH-DSA-256f"][2]})
    record("hybrid_signature_size",
           {"Ed25519+ML-DSA-65": 3373, "Ed25519+SLH-DSA-128s": 7920},
           {"Ed25519+ML-DSA-65": 64 + MLDSA["ML-DSA-65"][2],
            "Ed25519+SLH-DSA-128s": 64 + SLHDSA["SLH-DSA-128s"][2]})

    def hybrid_verify(classical_ok, pq_ok, policy="both-required"):
        if policy == "both-required":
            return "accepted" if classical_ok and pq_ok else "rejected"
        return "accepted" if classical_ok or pq_ok else "rejected"

    record("hybrid_verification_policy",
           ["accepted", "rejected", "rejected"],
           [hybrid_verify(True, True), hybrid_verify(True, False),
            hybrid_verify(False, True)])

    def install(current_counter, offered_counter):
        return ("accepted" if offered_counter > current_counter
                else "rejected-rollback")

    record("rollback_attempt_rejection",
           ["accepted", "rejected-rollback", "rejected-rollback"],
           [install(10, 11), install(10, 10), install(10, 9)])

    def negotiate(alg):
        return "accepted" if alg in KNOWN else "rejected-unknown-algorithm"

    record("unknown_signature_algorithm",
           ["accepted", "rejected-unknown-algorithm"],
           [negotiate("ML-DSA-65"), negotiate("ML-DSA-999")])

    def admit_blob(size):
        return "rejected-oversized" if size > MAX_SIG_BLOB else "admitted"

    record("oversized_signature_blob",
           ["admitted", "rejected-oversized"],
           [admit_blob(49856 + 64), admit_blob(MAX_SIG_BLOB + 1)])

    revoked = {"key-2025"}

    def verify_key(key_id):
        return "rejected-revoked" if key_id in revoked else "accepted"

    record("compromised_key_revocation",
           ["rejected-revoked", "accepted"],
           [verify_key("key-2025"), verify_key("key-2026")])

    record("sig_size_ratio_slh128s_vs_mldsa65",
           2.4, round(SLHDSA["SLH-DSA-128s"][2] / MLDSA["ML-DSA-65"][2], 1))

    overall = all(c["pass"] for c in cases)
    return {"cases": cases, "overall_pass": overall}


def main():
    summary = run_cases()
    print(json.dumps(summary, indent=2, sort_keys=True))
    if not summary["overall_pass"]:
        print("HARNESS ABORT: one or more cases failed", file=sys.stderr)
        return 1
    print("HARNESS PASS: all cases passed", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
