# blood-totp

> [!WARNING]
> **Pre-alpha & unaudited.** `blood-totp` targets **Blood `0.0.22`** (pre-alpha; APIs may change
> before 1.0) and builds on Blood's `std.crypto` primitives (HMAC, SHA-1/SHA-256/SHA-512,
> constant-time comparison), which have not yet been independently audited. Do not use in
> production systems requiring audited cryptography.

Pure-Blood implementation of **HOTP** ([RFC 4226](https://datatracker.ietf.org/doc/html/rfc4226)),
**TOTP** ([RFC 6238](https://datatracker.ietf.org/doc/html/rfc6238)), **Base32**
([RFC 4648](https://datatracker.ietf.org/doc/html/rfc4648)), **`otpauth://` Key URIs**, and
**hashed single-use recovery codes**.

- **Zero `unsafe`, zero FFI, `caps: []`:** the library requires no ambient clock, randomness,
  filesystem, or network capabilities — callers pass Unix timestamps and random bytes explicitly.
- **Constant-time verification & memory hygiene:** OTP codes and recovery code hashes are compared
  with `std.crypto.ct_eq_fixed` without early-exit short-circuiting across windows or hash lists;
  temporary HMAC tags, formatted code buffers, and normalized secret/recovery scratch buffers are
  wiped with `std.mem.volatile_zero`.
- **Verified with RFC vectors, property tests, and model checking:** covers all RFC 4226 Appendix D
  and RFC 6238 Appendix B test vectors, RFC 4648 Section 10 Base32 vectors, `pkg/verify` property
  tests, and exhaustive `verify.spec` model-checking + SUT conformance + mutation gates.

## Install

Requires **Blood `0.0.22`** and **Clang 16+**.

```sh
blood pkg add github:travisjeffery/blood-totp@v0.1.0
blood pkg lock
```

In `package.blood`:

```blood
Package {
    name: "my-app"
    deps: [
        Dep {
            name: "blood-totp"
            source: .Git { url: "https://github.com/travisjeffery/blood-totp.git", tag: "v0.1.0" }
            caps: []
        }
    ]
}
```

The library exports its API in `namespace totp`.

## Usage

### TOTP generation, skew window, and replay protection

```blood
let secret = totp.decode_base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")?
let cfg = totp.TotpConfig.default() // SHA1, 6 digits, 30s period, T0 = 0
let now: u64 = 1_700_000_000

let code = totp.totp(secret, now, cfg)?

// Verify with +/- 1 step skew window and monotonic replay protection
let opts = totp.VerifyOptions.default() // window: 1, last_used_step: .None
match totp.verify_totp(secret, code, now + 15, cfg, opts)? {
    .Valid { step } => {
        // Persist `step`; replaying the same or earlier step now returns .Replayed { step }
        let again = totp.verify_totp(
            secret,
            code,
            now + 15,
            cfg,
            opts.with_last_used_step(step),
        )?
        assert again == .Replayed { step }
    }
    .Replayed { .. } => ()
    .Invalid => ()
}
```

For custom replay stores (e.g. a set of used steps rather than a monotonic watermark), use
`totp.verify_totp_with`:

```blood
let used = Set.new<u64>()
let res = totp.verify_totp_with(secret, code, now, cfg, 1) { step => used.contains(step) }?
```

### HOTP (RFC 4226)

```blood
let secret = b"12345678901234567890"
let cfg = totp.HotpConfig.default() // SHA1, 6 digits
let code = totp.hotp(secret, 0, cfg)? // "755224"

// Verify with lookahead resynchronization (checks counters 0..=5)
if totp.verify_hotp(secret, code, 0, cfg, 5)? is .Some(matched_counter) {
    let next_counter = matched_counter + 1
    assert next_counter == 1
}
```

### `otpauth://` URI codec

```blood
let secret: Vec<u8> = b"12345678901234567890"
let cfg = totp.TotpConfig.default().with_algorithm(.Sha256).with_digits(8).with_period(30)
let uri = totp.OtpAuthUri.totp("alice@example.com", secret, .Some("Acme Corp"), cfg)

let encoded = totp.format_uri(uri)?
let parsed = totp.parse_uri(encoded)?
assert parsed == uri
```

### Recovery codes (hashed storage & single-use consumption)

```blood
// Obtain cryptographically secure random bytes from std.sys.Random in production.
let cfg = totp.RecoveryConfig.default() // 2 groups of 4 chars (XXXX-XXXX), 5 bytes per code
let needed = cfg.required_bytes(3)      // 15 bytes
let entropy: [u8; 15] = [
    0x11, 0x22, 0x33, 0x44, 0x55,
    0x66, 0x77, 0x88, 0x99, 0xaa,
    0xbb, 0xcc, 0xdd, 0xee, 0xff,
]
let salt = b"account:alice"

// Show `display_codes` to the user once; persist only `stored_hashes` (e.g. via `.to_hex()`).
let (display_codes, stored_hashes) = totp.generate_recovery_set(entropy, 3, cfg, salt)?
let hex = stored_hashes[0].to_hex()
let reloaded = totp.RecoveryCodeHash.from_hex(hex)?
assert reloaded == stored_hashes[0]

// User input is normalized (case-insensitive; ignores spaces, tabs, hyphens, underscores).
assert totp.consume_recovery_code(display_codes[0], mut stored_hashes, salt)
assert !totp.consume_recovery_code(display_codes[0], mut stored_hashes, salt)
```

## API Overview

All public items live in `namespace totp` and carry `///` doc comments.

| Area | Types & Functions |
|---|---|
| **Core & Errors** | `Algorithm` (`Sha1`, `Sha256`, `Sha512`; `.as_str`, `.parse`, `.digest_len`), `Error` (`EmptySecret`, `InvalidDigits`, `InvalidPeriod`, `TimeBeforeEpoch`, `InvalidBase32`, `InvalidUri`, `InvalidRecoveryConfig`, `InsufficientEntropy`, `InvalidRecoveryCode`, `InvalidHash`), `HotpConfig`, `TotpConfig`, `VerifyOptions`, `Verification` (`Valid { step }`, `Invalid`, `Replayed { step }`) |
| **Base32** | `encode_base32`, `encode_base32_padded`, `decode_base32` |
| **HOTP** | `hotp`, `hotp_code`, `format_code`, `verify_hotp` |
| **TOTP** | `time_step`, `totp`, `totp_code`, `verify_totp`, `verify_totp_with` |
| **`otpauth://` URI** | `OtpKind` (`Totp { period }`, `Hotp { counter }`), `OtpAuthUri` (`.totp`, `.hotp`, `.totp_config`, `.hotp_config`, redacted `Show`), `format_uri`, `parse_uri` |
| **Recovery Codes** | `RecoveryConfig` (`.code_len`, `.bytes_per_code`, `.required_bytes`, `.validate`), `RecoveryCodeHash` (`.from_bytes`, `.to_bytes`, `.to_hex`, `.from_hex`, `.matches`, constant-time `Eq`, redacted `Show`), `normalize_recovery_code`, `format_recovery_code`, `hash_recovery_code`, `generate_recovery_codes`, `generate_recovery_set`, `verify_recovery_code`, `consume_recovery_code` |

## Architecture Notes

- **Workspace & packaging layout:** The library package lives at the repository root
  (`package.blood` with `src: "src"`, `caps: []`), while runnable examples live in a separate
  workspace member (`examples/package.blood`, `caps: [.Stdio]`). When downstream projects run
  `blood pkg add github:travisjeffery/blood-totp@v0.1.0`, Blood stages only the root library
  package without nested workspace members or `test_deps` (`pkg/verify`).
- **Pure `caps: []` design:** Neither the library nor its tests require host capabilities. Passing
  `unix_time: u64` and `random_bytes: [u8]` explicitly keeps every function deterministic,
  testable without mocks, and safe to depend on with `caps: []`.
- **Base32:** Delegates to `std.enc.base32_str` / `std.enc.base32_decode_vec` (SIMD-accelerated
  RFC 4648 implementation with strict §3.5 canonical zero trailing-bit enforcement), adding
  case-insensitive normalization and transparent padded/unpadded acceptance while wiping the
  temporary normalized buffer on exit.
- **HOTP / TOTP:** Uses `std.crypto.hmac_sha{1,256,512}_into` into a stack buffer wiped via
  `defer std.mem.volatile_zero`. Verification checks every step in the configured window/lookahead
  without early exit, compares fixed-width ASCII digit buffers via `std.crypto.ct_eq_fixed`, and
  saturates window bounds at `0` and `u64.MAX` to prevent arithmetic traps.
- **`otpauth://` codec:** Formats labels and query parameters with `std.enc.PercentSet.Component`
  and decodes strictly with `std.enc.percent_decode_bytes` (preserving literal `+` per RFC 3986).
  Rejects duplicate known query parameters, fragments, control characters, mismatched label/query
  issuers, `period` on HOTP, and `counter` on TOTP.
- **Recovery codes:** Uses an unambiguous 32-character alphabet (`23456789ABCDEFGHJKLMNPQRSTUVWXYZ`,
  omitting `0`, `1`, `I`, `O`) consuming 5 bits per character for zero modulo bias. Plaintext codes
  are hashed with domain-separated SHA-256 (`"blood-totp:recovery:v1\0" || salt_len_be64 || salt ||
  normalized_code`), and `verify_recovery_code` / `consume_recovery_code` scan all stored hashes in
  constant time.

## Capabilities

| Package | `caps` | `test_caps` | Notes |
|---|---|---|---|
| `blood-totp` (`.`) | `[]` | `[]` | Pure library; zero `unsafe`, zero FFI. `test_deps` uses `verify` (not fetched by consumers). |
| `blood-totp-examples` (`examples/`) | `[.Stdio]` | `[]` | Runnable walkthrough binary only. |

## Development & Testing

```sh
# Fetch locked test dependency (pkg/verify)
blood pkg fetch

# Type-check and ownership-check the workspace
blood check

# Run static lints
blood lint

# Run all unit, RFC test vector, property, and model-checking tests
BLOOD_NO_VERDICT_CACHE=1 blood test

# Build and run the example binary
blood build totp_examples.main -o ./blood-totp-examples
./blood-totp-examples
```

## License

MIT — Copyright (c) 2026 Travis Jeffery. See [LICENSE](LICENSE).
