# Proof-carrying machine agency

**CAIN-42 is an AGI–RSI superorganism on a Byzantine trust fabric. It doesn't read prompts; it gates actions.**
Main repo: [CAIN-42-Superorganism](https://github.com/cainstudio/CAIN-42-Superorganism) · **AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

Every consequential governed operation can carry a signed, chained **GovernanceProofEnvelope**. The envelope states what was governed, under which verified conditions, and **which parts were UNKNOWN, UNCONTROLLED, UNVERIFIED, SIMULATED or outside the boundary**. A proof never creates authority.

Folders: `e34`/`e38` proof-carrying machine agency, `e31` universal proof of governance, `proof-fabric` (test vectors + verifier history), and `auditor-kit`. The status is a tested library, pre-production.


## Verify, don't trust

Each folder under `evidence/` ships its own standalone verifier (`verify_*.py`, or `verify_*.py.txt` to rename). These need only the standard library plus `pip install cryptography` and import no CAIN code. Pin keys from the issuer, not from the bundle.

## Not claimed

These are evidence and verifiers, not the implementation, which is FIRME AI CORPORATION IP. The work was done by the same team that wrote the code. There has been **no third-party audit and no external reviewer yet**. Validators are vendor-operated in one administrative domain. Read each folder's README and limitations before quoting.
