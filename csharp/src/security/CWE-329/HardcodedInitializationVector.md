<!-- Copyright (c) 2025 GitHub, Inc. Licensed under the MIT License; see LICENSE. -->

# Hard-coded initialization vector

A zero-filled or explicitly zero-initialized IV is fixed rather than fresh. With block ciphers that require an IV, reuse can make encryption deterministic and reveal relationships between plaintexts.

Generate a new cryptographically random IV for each encryption, and store it with the ciphertext.

This query detects only zero-filled byte arrays directly assigned to a symmetric algorithm's `IV` property. It does not detect nonzero constants, IVs passed through variables or helper methods, or IVs derived from a password-based KDF. It does not check the cipher mode or whether the IV is used for encryption.

## References

- CWE-329: [Generation of Predictable IV with CBC Mode](https://cwe.mitre.org/data/definitions/329.html)
