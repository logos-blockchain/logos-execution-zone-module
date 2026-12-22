# Logos Execution Zone Core Module

### Pending messages

`list_pending_messages()` lists messages addressed to the currently open wallet
without receiving them. Its JSON response distinguishes a successful empty
`messages` array from errors (`success: false`, with `error` and, for FFI
failures, `ffi_error`). Each entry has a decimal-string `position`, hex account
and program identifiers, and `message_hex` (the exact bytes, not a decoded amount).
These records are private wallet data, not an application-facing feed.

`receive_pending_message(position, fee_params_json, dry_run)` processes a
selected pending message using the wallet's existing fee options and transaction
result envelope (plus `ffi_error`). Use the precise decimal-string position
from the current wallet/zone. Receipt execution may involve fees, other eligible
pending native credits swept by the upstream wallet, and program execution.
A dry run can discover/persist a recipient account locally; it does not submit
the receipt. A successful non-dry-run response means submitted, not confirmed.
Wait for inclusion and sync before displaying an updated balance. Never
automatically retry an ambiguous submission. The calling wallet must review
the operation and obtain appropriate user approval before a real receive.

### Setup

#### IDE

If you're using an IDE with CMake integration make sure it points to the same cmake directory as the `justfile`, which defaults to `build`.

This will reduce friction when working on the project.

#### Nix

* Use `nix flake update` to bring all nix context and packages
* Use `nix build` to build the package
* Use `nix run` to launch the module-viewer and check your module loads properly
* Use `nix develop` to setup your IDE
