## MODIFIED Requirements

### Requirement: RSA public exponents
`RSA_OAEP` SHALL work with every public exponent that the device profile capability accepts, up to 256 bits, not only with exponents that fit in a machine word.

#### Scenario: RSA public exponent larger than a machine word
- **WHEN** a key struct is wrapped with the valid sample profile key whose public exponent is a 256-bit integer coprime with the modulus
- **THEN** the wrapping succeeds, and each chunk is the raw RSA operation of its OAEP encoding, computed with `math/big` over the same modulus and exponent

#### Scenario: RSA public exponent above 256 bits
- **WHEN** the rejected sample profile whose key has the exponent `n - 2` of its 2048-bit modulus is loaded
- **THEN** loading fails with the key-constraint error, before any key struct is wrapped
