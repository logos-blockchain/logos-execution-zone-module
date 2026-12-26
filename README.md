# Logos Execution Zone Core Module

### Setup

#### IDE

If you're using an IDE with CMake integration make sure it points to the same cmake directory as the `justfile`, which defaults to `build`.

This will reduce friction when working on the project.

#### Nix

* Use `nix flake update` to bring all nix context and packages
* Use `nix build` to build the package
* Use `nix run` to launch the module-viewer and check your module loads properly
* Use `nix develop` to setup your IDE

### Experimental LEZ Code (public v0 and private v1)

These are draft interoperability interfaces, not an adopted standard or
released LEZ Core capability. Existing public methods (`encode_receive_code`
and `decode_receive_code`) and their Bech32m wire format remain unchanged.

Private v1 extends the same proposal: [LEZ public reference #1208](https://github.com/logos-blockchain/logos-execution-zone/pull/1208),
[Core public integration #91](https://github.com/logos-blockchain/logos-execution-zone-module/pull/91),
and [design discussion #1197](https://github.com/logos-blockchain/logos-execution-zone/issues/1197).
The private implementation uses the shared Rust codec and additive native
FFI, not a C++ reimplementation. It supports regular private recipients only.

- `encode_private_receive_code(zone_id_hex, account_id_hex, nullifier_public_key_hex, viewing_public_key_hex)`:
  inputs are canonical lowercase hex (32, 32, 32, and 1184 raw bytes).
  Returns the canonical 1693-character `lezp:` code, or an empty string on
  failure. Caller must supply a trusted, current post-genesis LEZ ZoneId
  and the verified local regular account's public receive key pair and
  expected account ID. The Rust codec checks the ML-KEM encoding and
  derives the account ID; it does not prove ownership.
- `decode_private_receive_code(expected_zone_id_hex, code)`:
  returns compact JSON containing `format_version` (1), `key_suite`
  ("regular-ml-kem-768"), `zone_id_hex`, `account_id_hex`,
  `nullifier_public_key`, `viewing_public_key`, and
  `recipient_fingerprint_hex` (16-byte/32-character lowercase hex), or an
  empty string on failure. The decoder requires the expected zone
  independently of the code, never trusts a zone from untrusted input,
  and checks the native response zone against that expectation again.

Both methods are offline, wallet-handle independent, and perform no
wallet creation, synchronization, signing or broadcast. Only public
receive-key data is carried, but it is privacy-sensitive: don't log it or
send it to resolvers. A checksum or fingerprint by itself does not
authenticate the recipient. The module does not establish a trusted chain
connection or verify current zone freshness; applications must perform
those checks and bind the exact reviewed recipient/intent before Send
integration. Existing private-account selection and transaction routes
are unchanged. No private-secret exposure, new consensus behavior or
mandatory registry.

#### Experimental dependency and verification

This stacked draft requires the native ABI from LEZ private v1
(reference commit `870299023` following the public `f94ca232c` draft).
The official `flake.nix` and lock remain unchanged; use an explicit
local experimental dependency override for native integration, e.g.
`--override-input logos-execution-zone path:/path/to/private-lez-checkout --no-write-lock-file`.
Do not ship this as an official LEZ Core dependency before upstream
adopts and releases the ABI. No live transactions are required.

`nix build .#unit-tests -L --no-link --no-write-lock-file` checks mocked
module behavior; `tests/private_receive_code_native.cpp` is a standalone
C++ smoke test for the real signed-reference native library and generated
header. Link it with the normal Core module sources, pinned Logos SDK
headers and `core_ffi`. It exercises the exact synthetic LEZ v1 fixture,
public v0, wrong zone, malformed/invalid keys, wrong account ID,
corruption and wrong-format rejection without a wallet or module context.
