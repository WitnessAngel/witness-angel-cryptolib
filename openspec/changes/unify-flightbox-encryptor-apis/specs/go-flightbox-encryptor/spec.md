## MODIFIED Requirements

### Requirement: Error reporting
Every fallible operation SHALL return an error value, never panic on any input or hook behaviour. Errors SHALL carry a kind from a single documented set, comparable with the standard error-matching functions of the language.

#### Scenario: Nil and zero values
- **WHEN** `Close`, `Write`, `ReadFrom` or `FinalizeCryptainer` is called on a nil `*Encryptor` (as `NewInlineEncryptor` and `NewOffloadedEncryptor` return with an error) or a zero `Encryptor`, or an accessor on a nil or zero `FinishedCryptainer` or `DeviceProfile`
- **THEN** `Close` returns nil, the other encryptor methods and `WriteTo` the wrong-state error, the accessors zero values, and nothing panics

#### Scenario: Shard sizes beyond the int range
- **WHEN** a Shamir split is asked for more shards of a secret than an `int` can address, on a 32-bit or a 64-bit platform
- **THEN** it fails with the invalid-argument error before any allocation or random draw, instead of a wrapped size making it panic
