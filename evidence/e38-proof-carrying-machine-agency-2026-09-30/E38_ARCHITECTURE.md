# E38 architecture

E38 extends E34 (`CAINProofCarryingAgencyFabric`), E31 (proof kernel, transparency log, GIP carriers, translator, handshake) and E37 (execution mesh) -- it replaces none of them.

```
AGENT -> DISCOVER -> MANIFEST V3 -> PROOF REQUIREMENTS -> HANDSHAKE V3 -> CAIN DECISION -> E8 COMMIT -> EXECUTION -> 12 LAYER PROOFS -> ACTION PROOF -> RECEIPT CHAIN -> TRANSPARENCY LOG -> GIP (MCP/A2A) -> DOMAIN B VERIFIES (evidence only)
```

Verdicts: VALID / INVALID / INCOMPLETE / STALE / REVOKED / UNKNOWN. PROOF IS NOT AUTHORITY.
