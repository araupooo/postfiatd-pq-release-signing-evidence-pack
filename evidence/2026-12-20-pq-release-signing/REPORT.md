# Postfiatd post-quantum release-signing evidence pack

Date: 2026-12-20. Pinned postfiatd commit
`0085a1ff885d6a446369cf73a4430f75af22be55`. Primary sources: FIPS 204
(ML-DSA), FIPS 205 (SLH-DSA).

Labels: **verified** = local harness model or pinned-source/FIPS text;
**documented-only** = stated, not exercised; **unproven** = no claim.

## Current state at the pin

- Signing key types are classical only: `include/xrpl/protocol/KeyType.h:28-30`
  (`enum class KeyType { secp256k1 = 0, ed25519 = 1 }`). No ML-DSA/Dilithium
  or SLH-DSA/SPHINCS symbol in `src/` or `include/` at the pin. **verified**
- Manifest sequence/revocation exists for validator manifests:
  `src/xrpld/app/misc/Manifest.h:71-97` (higher sequence supersedes,
  0xFFFFFFFF revokes) — the closest pinned analogue for key-compromise
  response. **documented-only** for release signing.

## Architecture map

| Area | ML-DSA (FIPS 204) | SLH-DSA (FIPS 205) | Label |
|---|---|---|---|
| parameter sets | 44 (cat 2) pk1312 sk2560 sig2420; 65 (cat 3) pk1952 sk4032 sig3309; 87 (cat 5) pk2592 sk4896 sig4627 | 128s pk32 sig7856; 128f sig17088; 192s pk48 sig16224; 256s pk64 sig29792; 256f sig49856 | verified (FIPS tables + harness sizing) |
| hybrid classical+PQ | Ed25519+ML-DSA-65 signature blob 3373 B | Ed25519+SLH-DSA-128s 7920 B; SLH-128s sig is 2.4x ML-DSA-65 sig | verified (local model) |
| hybrid verification policy | both-required: either failing rejects | same policy model | verified (local model); deployment policy documented-only |
| rollback protection | monotonic version counter, offered must exceed installed | same | verified (local model); unproven in postfiatd (no release counter at pin) |
| key-compromise response | revocation list checked before verify; analogue Manifest.h sequence revocation | same | verified (local model); documented-only in source |

## Negative cases

| Case | Harness case | Result | Label |
|---|---|---|---|
| rollback attempt | `rollback_attempt_rejection` | equal/lower counter rejected-rollback, higher accepted | verified (local model) |
| unknown signature algorithm | `unknown_signature_algorithm` | ML-DSA-999 rejected-unknown-algorithm | verified (local model); unproven in postfiatd (KeyType.h:28-30 has only classical types) |
| oversized signature blob | `oversized_signature_blob` | largest hybrid blob 49920 B admitted under 64KiB cap; cap+1 rejected | verified (local model) |
| compromised-key revocation | `compromised_key_revocation` | revoked key rejected, successor accepted | verified (local model) |

9 harness cases, overall_pass true, non-zero exit on failure.

## What this does not prove

- No ML-DSA/SLH-DSA implementation was run; sizing/policy arithmetic only.
- No live release pipeline, HSM, transparency log, or production claim.
- Hybrid both-required vs either-accepted is a policy choice modeled, not
  evaluated against a real deployment threat model.
- Rollback counter storage (TPM/secure element/filesystem) unproven.
