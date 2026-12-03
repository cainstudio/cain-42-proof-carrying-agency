# E38 limitations

- In-process TESTED library on one host; the second trust domain and the eleven conformance counterparts are reference/mock implementations, not real vendors.
- CAIN-GIP v2 is a reference interchange layer carried in MCP/A2A/HTTP/... messages in-process; it is not an Internet, MCP or A2A standard and no live MCP/A2A server integration was tested.
- Zero-knowledge proofs are NOT IMPLEMENTED; selective disclosure is salted commitments + RFC 6962 inclusion.
- Hardware attestation is UNKNOWN (no TEE on this host); third-party verification is NOT AVAILABLE.
- Revocation propagation is measured in-process across subscriber domains; network propagation is NOT TESTED.
- Action proofs bind governance conditions and provenance; they do not show that an action was safe, correct or truthful.
- Claim graph: 10 of 64 public claims are fully linked; the rest are NOT FULLY VERIFIED, mostly because older bundles carry no source commitments or test results.
- Not hosted, no customers, not third-party reviewed.
