#ifndef LEZ_CORE_MODULE_H
#define LEZ_CORE_MODULE_H

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>

#include "lez_chain_checkpoints.h"

#include <logos_json.h>
#include <logos_module_context.h>

extern "C" {
#include <core_ffi.h>
}

constexpr const char* LEZ_NO_WALLET_DIR = "-";

// Universal (Qt-free) execution-zone core module. The Qt glue (provider
// object + plugin) is generated from this header by logos-cpp-generator, which
// maps the std return types below to the Qt signatures callers invoke:
//   std::string -> QString, int64_t -> int, LogosList -> QVariantList.
//
// NOTE: the generator parses this header line-by-line and only recognises a
// method when its declaration ends with ';' on a single line. Keep every
// method declaration on ONE line — multi-line signatures are silently dropped.
//
// This seems to be fixed upstream in logos-cpp-sdk #91;
// (tracked in https://github.com/logos-co/logos-cpp-sdk/issues/59)
// but our current pinned SDK does not include it; so instead we keep everything
// single-line and disable formatting for this region
//
// clang-format off
class LEZCoreModule : public LogosModuleContext {
public:
    LEZCoreModule();
    ~LEZCoreModule();

    LEZCoreModule(const LEZCoreModule&) = delete;
    LEZCoreModule& operator=(const LEZCoreModule&) = delete;

    std::string wallet_dir();
    std::string sequencer_dir();

    /// Prepares `home` (empty for `sequencer_dir()`) for `start_sequencer`, like `sequencer_service setup`. `json_args`: `{"config": <path>, "funding_public_key": <hex>, "create_channel"?: bool}`. Returns the channel signing public key in hex, the key to stake; empty on failure.
    std::string setup_sequencer(const std::string& home, const std::string& json_args);
    /// Whether `home` (empty for `sequencer_dir()`) is set up, i.e. `setup_sequencer` wrote its config there; false without a home to check.
    bool is_sequencer_set_up(const std::string& home);
    /// Starts the sequencer out of `home` (empty for `sequencer_dir()`), like `sequencer_service start`. `json_args` overrides its defaults, passed through to core_ffi (see `sequencer_ffi_start_sequencer`): `config`, `create_channel`, `wait_for_channel`, `channel_signing_key_file`, `funding_public_key`, `bedrock_node_url`, `channel_id`, `rpc_listen_address`, `metrics_listen_address`, `gossip_listen_addr` and `gossip_bootstrap_peers` (an array); empty for none. The start runs on its own thread, since it only comes up once the Bedrock node answers (or, with `wait_for_channel`, the channel exists): a failure that shows up within a second is returned, any later one is reported by `getStatus`.
    int64_t start_sequencer(const std::string& home, const std::string& json_args);
    /// Stopping a start that is still running makes it stop as soon as it is up.
    int64_t stop_sequencer();
    /// Whether every task of the started sequencer is still running; false when none is.
    bool sequencer_is_healthy();
    void init_logger(const std::string& level);

    std::string create_new(const std::string& config_path, const std::string& storage_path, const std::string& password, bool force_rpc);
    int64_t open(const std::string& config_path, const std::string& storage_path, const std::string& password, bool force_rpc);
    int64_t save();

    int64_t restore_storage(const std::string& mnemonic, uint64_t depth);
    int64_t reset_storage(const std::string& config_path, bool clean_wallet_data);

    // === Account Management ===
    std::string create_account_public();
    std::string create_account_private();
    LogosList list_accounts();

    // === Account Queries ===
    std::string get_balance(const std::string& account_id_hex, bool is_public);
    std::string get_account_public(const std::string& account_id_hex);
    std::string get_account_private(const std::string& account_id_hex);
    std::string get_public_account_initial_key(const std::string& account_id_hex);
    std::string get_private_account_keys(const std::string& account_id_hex);

    // === Account Encoding ===
    std::string account_id_to_base58(const std::string& account_id_hex);
    std::string account_id_from_base58(const std::string& base58_str);

    // === Blockchain Synchronisation ===
    int64_t sync_to_block(int64_t block_id);
    int64_t get_last_synced_block();
    int64_t get_current_block_height();

    // === Operations ===
    // Every send takes two trailing arguments that apply to that call only:
    // `fee_params_json`: "" for the wallet's defaults, or an object with any of "gas_limit",
    //   "max_fee", "tip", "headroom_blocks" (decimal strings), "payer", "refund_to" (account ids),
    //   "payer_is_public", and "allow_revert" (send a public transaction even if it would revert).
    // `dry_run`: simulate instead of sending; the result has an empty "tx_hash".
    // Every result carries "is_dry_run", "dry_run" (the simulation report, else null) and "fee"
    // (what the send declared or would declare, else null).
    std::string get_fee_state();
    // A fresh public account is claimed by its first funded transfer (`to` owned by
    // this wallet); there is no separate registration under fees.
    std::string transfer_public(const std::string& from_hex, const std::string& to_hex, const std::string& amount_le16_hex, const std::string& fee_params_json, bool dry_run);
    std::string transfer_shielded(const std::string& from_hex, const std::string& to_keys_json, const std::string& amount_le16_hex, const std::string& fee_params_json, bool dry_run);
    std::string transfer_deshielded(const std::string& from_hex, const std::string& to_hex, const std::string& amount_le16_hex, const std::string& fee_params_json, bool dry_run);
    std::string transfer_private(const std::string& from_hex, const std::string& to_keys_json, const std::string& amount_le16_hex, const std::string& fee_params_json, bool dry_run);
    std::string transfer_shielded_owned(const std::string& from_hex, const std::string& to_hex, const std::string& amount_le16_hex, const std::string& fee_params_json, bool dry_run);
    std::string transfer_private_owned(const std::string& from_hex, const std::string& to_hex, const std::string& amount_le16_hex, const std::string& fee_params_json, bool dry_run);

    // `message` uses a byte-string (`bstr`) IPC type so the auto-generated
    // Qt/QtRO glue can serialize it across the module process boundary. Declaring
    // it as std::vector<uint32_t> makes the header->LIDL generator fall back to an
    // opaque `any` with no QDataStream operators, silently dropping every argument
    // over QtRO. The bytes are the Borsh-serialized message, passed to the
    // FFI untouched (`lee` expects preserialized message).
    //
    // `payer_account_id_hex` names the fee payer: one of the signing accounts, or any
    // other public account whose key the wallet holds (it co-signs). Empty = self-pay
    // from the first funded signing account.
    //
    // `actor_state_program_account_ids_hex` selects which program's actor_state of each account the call
    // sees: empty, or one entry per account, where "" means the called program's actor_state.
    std::string send_generic_public_transaction(const std::vector<std::string>& account_ids, const uint64_t root_mention, const std::vector<bool>& signing_requirements, const std::vector<uint8_t>& message, const std::string& payer_account_id_hex, const std::vector<std::string>& actor_state_program_account_ids_hex, const std::string& fee_params_json, bool dry_run);
    // `program_kind_json` and each `dependency_kinds_json` entry (same order as `program_dependencies`)
    // is {"kind": "disclosed"|"shadow"|"undisclosed", "account_id": hex}; "account_id" is optional
    // for shadow, and "undisclosed" also takes "program_header": {"image_id_hex",
    // "program_first_segment_hex", "immutable"} and "membership_proof": {"index", "path": [hex, ...]}.
    // An empty `program_elf` runs the disclosed program at "account_id" natively.
    std::string send_generic_private_transaction(const std::vector<std::string>& account_ids, const uint64_t root_mention, const std::vector<uint8_t>& message, const std::vector<uint8_t>& program_elf, const std::string& program_kind_json, const std::vector<std::vector<uint8_t>>& program_dependencies, const std::vector<std::string>& dependency_kinds_json, const std::vector<std::string>& actor_state_program_account_ids_hex, const std::string& fee_params_json, bool dry_run);
    // Like `send_generic_private_transaction`, but each account is described rather than assumed to
    // be one of this wallet's private accounts, so a private transaction can also mention public
    // accounts and create accounts for other users. Each `accounts_json` entry is one of
    //   {"kind": "private_owned", "account_id": hex}   this wallet's private account
    //   {"kind": "public", "account_id": hex}          a public account this wallet signs for
    //   {"kind": "public_no_sign", "account_id": hex}  a public account mentioned without signing
    //   {"kind": "private_foreign", "nullifier_public_key": hex, "viewing_public_key": hex} a new private account under another user's keys
    // "private_foreign" takes the keys as `get_private_account_keys` returns them;
    // The other arguments are as for `send_generic_private_transaction`.
    std::string send_generic_private_transaction_with_accounts(const std::vector<std::string>& accounts_json, const uint64_t root_mention, const std::vector<uint8_t>& message, const std::vector<uint8_t>& program_elf, const std::string& program_kind_json, const std::vector<std::vector<uint8_t>>& program_dependencies, const std::vector<std::string>& dependency_kinds_json, const std::vector<std::string>& actor_state_program_account_ids_hex, const std::string& fee_params_json, bool dry_run);
    // Deploys `program_elf` via `program_loader`: one write-once segment account per
    // 96 KiB chunk of the ELF (in chain order), plus a header account pointing at the
    // chain. The wallet must hold the signing keys for every account passed in.
    //
    // Every deploy account is fresh and unfunded, so `payer_account_id_hex` must name a
    // funded public account whose key the wallet holds; it co-signs the fee. Empty
    // falls back to self-pay, which the sequencer rejects with PayerCannotFund.
    std::string send_program_deployment_transaction(const std::string& header_account_id_hex, const std::vector<std::string>& segment_account_ids_hex, const std::vector<uint8_t>& program_elf, bool immutable, const std::string& payer_account_id_hex, const std::string& fee_params_json, bool dry_run);

    bool poll_transaction_status(const std::string& tx_hash_hex);

    // === Remote transaction lookups (the wallet's sequencer, by hash) ===
    // Read-only: nothing is signed, no keys or wallet storage are read, and the sequencer learns
    // only the hash asked about. `tx_hash_hex` must be exactly 64 hex digits (no 0x, no spaces).
    // Both always return a JSON object with "status", "tx_hash" (normalised lower-case hex, null
    // for an invalid hash), "reported_by": "sequencer", "finality": "unproven" and "error": null,
    // or, when "status" is "error", {"kind", "ffi_error", "message"} with "kind" one of
    // "invalid_hash", "transport" (unreachable/no answer), "decode" (undecodable reply), "query"
    // (the sequencer answered with an error), "not_ready" (still bootstrapping; retry later),
    // "inconsistent" (it answered with another transaction), "wallet_unavailable", "internal".
    // An error is never an absent record: retry it; do not read it as "not found".
    //
    // get_transaction_by_hash: "status" "found" | "not_found" | "error", "block_id" (decimal
    // string or null), "transaction" (as `getTransaction` renders one, or null).
    //
    // get_transaction_receipt: "status" "applied" | "reverted" | "unknown" | "error";
    // "fee_exempt" (all fee fields zero); "receipt" null unless applied or reverted, else
    // {"success", "gas_exec", "gas_stor", "fee_base", "tip", "refund", "charged"}, all numbers
    // exact decimal strings, "charged" = fee_base + tip. A reverted transaction still paid it.
    // "unknown": the sequencer has no receipt for the hash, which is also the case for a block's
    // trailing fee and clock transactions. A receipt is what the sequencer reports, not a proof
    // that the transaction is final.
    //
    // Each signature MUST stay on a single line (see getTransactionsByAccount).
    std::string get_transaction_by_hash(const std::string& tx_hash_hex);
    std::string get_transaction_receipt(const std::string& tx_hash_hex);

    // === Remote block and chain-head discovery at the wallet's sequencer (T32-U2) ===
    // Read-only, as the transaction lookups above: nothing is signed, no keys or wallet storage are
    // read, and the sync cursor never moves. Each lookup has a 30 s asynchronous timeout.
    // Session acquisition, synchronous work and marshalling may extend call duration.
    // Every reply is a JSON object with "status", "reported_by": "sequencer", "finality":
    // "unproven", "finality_source": "sequencer_reported", "provenance", "checkpoint" and "error".
    //   "provenance": endpoint_kind, endpoint_id, endpoint_zone_id,
    //   endpoint_zone_verification and block_zone_binding ("unbound").
    //   Endpoint-zone verification does not bind a returned block to that zone.
    //   Unbound observations establish no trusted checkpoint.
    //   "checkpoint": unverified_zone for unbound observations; null when no
    //   checkpoint observation is made. No trusted finalized watermark.
    //   The ordered checkpoint tracker remains dormant until independently
    //   bound observations are available. Sequencer finality is never proof.
    //   Errors: {"kind", "ffi_error", "message", "violation"}, "kind" one of "invalid_block_id",
    //   "invalid_hash", "invalid_argument", "transport", "decode", "query", "not_ready",
    //   "inconsistent" ("violation" names the broken rule), "finality_violation",
    //   "wallet_unavailable", "internal". "unsettled" is not an error: the chain moved during the
    //   lookup and no claim is made; ask again.
    // Block JSON: {"block_id", "hash", "prev_block_hash", "timestamp", "bedrock_status":
    // "pending"|"safe"|"finalized", "transaction_count", "receipt_count"}, numbers as decimal
    // strings; "bedrock_status" is what the sequencer reports, never proof of finality.
    // block_id: decimal, no sign, spaces or leading zeros, at most 18446744073709551615.
    //
    // get_chain_head: "status" "present"|"empty"|"unsettled"|"error", "head" (block JSON).
    // get_block_header: "status" "found"|"not_found"|"unsettled"|"error", "block_id", "header" (block JSON).
    // get_block: as get_block_header, "block" (block JSON plus "transactions": each as
    //   getTransaction renders it, with "position", "role" ("user"|"bridge_deposit"|
    //   "system_upgrade"|"fee"|"clock"|"genesis") and "receipt" (null for fee and clock)).
    // get_transaction_inclusion: "status" "found"|"not_found"|"unsettled"|"error", "tx_hash",
    //   "block" {"block_id", "hash"}, "bedrock_status", "position", "role", "outcome"
    //   "applied"|"reverted"|"none", "fee_exempt", "receipt", all from the one verified block.
    std::string get_chain_head();
    std::string get_block_header(const std::string& block_id);
    std::string get_block(const std::string& block_id);
    std::string get_transaction_inclusion(const std::string& tx_hash_hex);

    // === Bridge (L1 Bedrock <-> L2) ===
    std::string bridge_withdraw(const std::string& from_hex, const std::string& bedrock_account_pk_hex, uint64_t amount, const std::string& fee_params_json, bool dry_run);

    // === Configuration ===
    std::string get_sequencer_addr();

    // === Labels ====
    bool check_label_available(const std::string& label);
    int64_t add_label(const std::string& label, const std::string& account_id_hex, bool is_private);
    std::string resolve_label(const std::string& label);
    std::vector<std::string> get_all_labels_for_account(const std::string& account_id_hex, bool is_private);
    
    // === Sequencer queries ===
    /// Account by id, accepting Base58 (canonical) or 32-byte hex. The returned
    /// JSON omits the id; callers inject the queried id themselves.
    std::string getAccount(const std::string& account_id);
    /// Block by decimal block id.
    std::string getBlockById(const std::string& block_id);
    /// Block by 32-byte hex hash.
    std::string getBlockByHash(const std::string& hash);
    /// Transaction by 32-byte hex hash.
    std::string getTransaction(const std::string& hash);
    /// Page of blocks: `before` = "" for the tip, else a block id to page back
    /// from; `limit` is the decimal max count.
    std::string getBlocks(const std::string& before, const std::string& limit);
    /// Tip block id as a bare decimal string.
    std::string getLastFinalizedBlockId();
    /// Executor status as JSON: { state: "Bootstrapping"|"Online", height, target_slot,
    /// replayed_up_to_slot, is_our_turn }; the numbers are decimal strings or null.
    /// Before the executor is up: { state: "Starting" }, or { state: "StartFailed", error_code }
    /// after a failed start. Empty string if the sequencer was never started or was stopped.
    std::string getStatus();
    /// Transactions touching `account_id` (Base58 or 32-byte hex), paginated by
    /// decimal `offset`/`limit`. As with `getTransaction`, each carries the
    /// `block_id` it is in and its `receipt`.
    //
    // MUST stay on a single line: the universal `--header-to-lidl` parser drops
    // methods whose parameter list spans multiple lines, so a wrapped signature
    // silently vanishes from the published LIDL contract (and thus from typed
    // consumers like lez_explorer_ui). clang-format off keeps the linter from
    // re-wrapping this long line.
    std::string getTransactionsByAccount(const std::string& account_id, const std::string& offset, const std::string& limit);

private:
    struct SequencerStart;
    struct ChainHistory;
    // Finalized checkpoints shared by the chain lookups, created on first use.
    std::shared_ptr<ChainHistory> chainHistory();
    uint64_t chainGeneration();
    chain_checkpoints::Verdict observeBlock(const chain_checkpoints::Observation& observation, uint64_t started_generation);
    chain_checkpoints::Verdict observeEmptyChain(const chain_checkpoints::Bytes32& zone_id, bool zone_verified,
                                                 const chain_checkpoints::Bytes32& endpoint_id, uint64_t started_generation);
    // Takes over the sequencer of a start that has finished, waiting up to `wait_ms` for it.
    void adoptSequencerStart(int64_t wait_ms);
    // Whether a start is still running, stopped or not. It holds the storage open until it ends.
    bool sequencerStartInFlight();

    WalletHandle* walletHandle = nullptr;
    SequencerServiceFFI* sequencerHandle = nullptr;
    // A start still running on its own thread.
    std::shared_ptr<SequencerStart> pendingStart;
    // A start that was stopped before it finished; it holds the storage until it does.
    std::shared_ptr<SequencerStart> abandonedStart;
    std::mutex chainHistoryMutex;
    std::shared_ptr<ChainHistory> chainHistoryState;
    int64_t lastStartError = 0;
};
// clang-format on

#endif // LEZ_CORE_MODULE_H
