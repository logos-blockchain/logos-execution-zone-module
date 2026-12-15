#include "lez_core_module.h"
#include "lez_core_ffi_marshalling.h"
#include "lez_chain_checkpoints.h"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <random>
#include <vector>
#include <fstream>

#include <nlohmann/json.hpp>

using namespace marshalling;

namespace {
    // Mentions borrow the identities' heap fields; free the identities only after use.
    bool buildAccountMentions(
        const std::vector<FfiAccountIdentity>& identities,
        const std::vector<std::string>& actor_state_program_account_ids_hex,
        std::vector<FfiAccountMention>& out_mentions,
        std::string& out_error
    ) {
        if (!actor_state_program_account_ids_hex.empty() && actor_state_program_account_ids_hex.size() != identities.size()) {
            out_error = "actor_state_program_account_ids_hex must be empty or match account_ids in size";
            return false;
        }

        out_mentions.clear();
        out_mentions.reserve(identities.size());
        for (size_t i = 0; i < identities.size(); ++i) {
            FfiAccountMention mention{};
            mention.identity = identities[i];
            // Left false, the wallet strips the account's authorization and signature. Authorize, as
            // `select_program_actor_state` does; the wallet itself demotes a PublicNoSign identity.
            mention.authorizes = true;

            const bool hasOverride =
                !actor_state_program_account_ids_hex.empty() && !actor_state_program_account_ids_hex[i].empty();
            if (hasOverride) {
                if (!hexToBytes32(actor_state_program_account_ids_hex[i], &mention.program_account_id)) {
                    out_error = "invalid actor_state_program_account_ids_hex[" + std::to_string(i) + "]";
                    return false;
                }
            } else {
                out_error =
                    "actor_state_program_account_ids_hex[" + std::to_string(i) +
                    "] is required when the root program's account id is unknown (shadow root without account_id)";
                return false;
            }
            out_mentions.push_back(mention);
        }
        return true;
    }

    // Identities for one private send. Those resolved by the wallet FFI hold Rust allocations
    // and go back through `wallet_ffi_free_account_identity`; foreign ones point at viewing keys
    // held here instead, so they must never reach it.
    struct PrivateSendAccounts {
        std::vector<FfiAccountIdentity> identities;
        std::vector<bool> resolved_by_ffi;
        std::vector<std::unique_ptr<std::vector<uint8_t>>> viewing_keys;

        PrivateSendAccounts() = default;
        PrivateSendAccounts(const PrivateSendAccounts&) = delete;
        PrivateSendAccounts& operator=(const PrivateSendAccounts&) = delete;

        ~PrivateSendAccounts() {
            for (size_t i = 0; i < identities.size(); ++i) {
                if (resolved_by_ffi[i])
                    wallet_ffi_free_account_identity(&identities[i]);
            }
        }

        void addResolved(const FfiAccountIdentity& identity) {
            identities.push_back(identity);
            resolved_by_ffi.push_back(true);
        }

        void addForeign(FfiAccountIdentity identity, std::vector<uint8_t> viewing_key) {
            viewing_keys.push_back(std::make_unique<std::vector<uint8_t>>(std::move(viewing_key)));
            identity.viewing_public_key = viewing_keys.back()->data();
            identity.viewing_public_key_len = static_cast<uintptr_t>(viewing_keys.back()->size());
            identities.push_back(identity);
            resolved_by_ffi.push_back(false);
        }
    };

    bool resolveOwnedPrivateAccounts(
        WalletHandle* wallet_handle,
        const std::vector<std::string>& account_ids,
        PrivateSendAccounts& accounts,
        std::string& error
    ) {
        for (size_t i = 0; i < account_ids.size(); ++i) {
            FfiBytes32 id{};
            if (!hexToBytes32(account_ids[i], &id)) {
                error = "invalid account_id_hex[" + std::to_string(i) + "]";
                return false;
            }
            FfiAccountIdentity identity{};
            const FfiOperationError ffi_error = wallet_ffi_resolve_private_account(wallet_handle, id, &identity);
            if (ffi_error != FfiOperationError_Success) {
                error = "wallet_ffi_resolve_private_account failed for account " + std::to_string(i) +
                        ": wallet FFI error " + std::to_string(ffi_error);
                return false;
            }
            accounts.addResolved(identity);
        }
        return true;
    }

    // ML-KEM-768 encapsulation key length; the wallet FFI rejects any other.
    constexpr size_t VIEWING_PUBLIC_KEY_LEN = 1184;

    // One `accounts_json` entry of `send_generic_private_transaction_with_accounts`.
    bool resolveDescribedAccount(
        WalletHandle* wallet_handle,
        const std::string& json,
        PrivateSendAccounts& accounts,
        std::string& error
    ) {
        const nlohmann::json doc = nlohmann::json::parse(json, nullptr, false);
        if (doc.is_discarded() || !doc.is_object() || !doc.contains(JsonKeys::Kind) ||
            !doc[JsonKeys::Kind].is_string()) {
            error = "needs a \"kind\"";
            return false;
        }
        const std::string kind = doc[JsonKeys::Kind].get<std::string>();

        if (kind == JsonKeys::KindPrivateForeign) {
            FfiAccountIdentity identity{};
            identity.kind = FfiAccountIdentityKind::FfiAccountIdentityKind_PrivateForeign;
            if (!doc.contains(JsonKeys::NullifierPublicKey) || !doc[JsonKeys::NullifierPublicKey].is_string() ||
                !hexToBytes32(doc[JsonKeys::NullifierPublicKey].get<std::string>(), &identity.nullifier_public_key)) {
                error = "private_foreign needs a 32-byte \"nullifier_public_key\"";
                return false;
            }
            std::vector<uint8_t> viewing_key;
            if (!doc.contains(JsonKeys::ViewingPublicKey) || !doc[JsonKeys::ViewingPublicKey].is_string() ||
                !hexToBytes(
                    doc[JsonKeys::ViewingPublicKey].get<std::string>(),
                    viewing_key,
                    static_cast<int>(VIEWING_PUBLIC_KEY_LEN)
                )) {
                error = "private_foreign needs a 1184-byte \"viewing_public_key\"";
                return false;
            }
            accounts.addForeign(identity, std::move(viewing_key));
            return true;
        }

        FfiBytes32 id{};
        if (!doc.contains(JsonKeys::AccountId) || !doc[JsonKeys::AccountId].is_string() ||
            !hexToBytes32(doc[JsonKeys::AccountId].get<std::string>(), &id)) {
            error = kind + " needs a 32-byte \"account_id\"";
            return false;
        }
        FfiAccountIdentity identity{};
        FfiOperationError ffi_error = FfiOperationError_Success;
        if (kind == JsonKeys::KindPrivateOwned) {
            ffi_error = wallet_ffi_resolve_private_account(wallet_handle, id, &identity);
        } else if (kind == JsonKeys::KindPublic || kind == JsonKeys::KindPublicNoSign) {
            ffi_error = wallet_ffi_resolve_public_account(id, kind == JsonKeys::KindPublic, &identity);
        } else {
            error = "unknown kind \"" + kind + "\"";
            return false;
        }
        if (ffi_error != FfiOperationError_Success) {
            error = "resolving " + kind + " failed: wallet FFI error " + std::to_string(ffi_error);
            return false;
        }
        accounts.addResolved(identity);
        return true;
    }

    // Applies one send's fee overrides and dry-run to the wallet and clears them on scope exit,
    // so they never leak into another caller's send. Do not send when `error()` is set.
    class SendOptions {
    public:
        SendOptions(WalletHandle* handle, const std::string& fee_params_json, const bool dry_run) : handle(handle) {
            if (!fee_params_json.empty()) {
                FfiFeeParams params{};
                bool allow_revert = false;
                if (!jsonToFeeParams(fee_params_json, &params, &allow_revert, &message)) {
                    return;
                }
                if (!apply(wallet_ffi_set_fee_params(handle, &params), fee_params_set, "fee params")) {
                    return;
                }
                if (allow_revert && !apply(wallet_ffi_set_allow_revert(handle, true), allow_revert_set, "allow_revert")) {
                    return;
                }
            }
            if (dry_run) {
                apply(wallet_ffi_set_dry_run(handle, true), dry_run_set, "dry run");
            }
        }

        ~SendOptions() {
            if (dry_run_set) {
                restore(wallet_ffi_set_dry_run(handle, false), "dry run");
            }
            if (allow_revert_set) {
                restore(wallet_ffi_set_allow_revert(handle, false), "allow_revert");
            }
            if (fee_params_set) {
                restore(wallet_ffi_set_fee_params(handle, nullptr), "fee params");
            }
        }

        SendOptions(const SendOptions&) = delete;
        SendOptions& operator=(const SendOptions&) = delete;

        const std::string& error() const {
            return message;
        }

    private:
        bool apply(const FfiOperationError error, bool& flag, const char* what) {
            if (error != FfiOperationError_Success) {
                message = std::string("failed to set ") + what + ": wallet FFI error " + std::to_string(error);
                return false;
            }
            flag = true;
            return true;
        }

        static void restore(const FfiOperationError error, const char* what) {
            if (error != FfiOperationError_Success) {
                fprintf(stderr, "failed to clear %s: wallet FFI error %d\n", what, error);
            }
        }

        WalletHandle* handle;
        std::string message;
        bool fee_params_set = false;
        bool allow_revert_set = false;
        bool dry_run_set = false;
    };

    // Shared by both generic private sends, which differ only in how they resolve their accounts.
    std::string sendGenericPrivateTransaction(
        WalletHandle* wallet_handle,
        const char* method,
        const std::vector<FfiAccountIdentity>& identities,
        const uint64_t root_mention,
        const std::vector<uint8_t>& message,
        const std::vector<uint8_t>& program_elf,
        const std::string& program_kind_json,
        const std::vector<std::vector<uint8_t>>& program_dependencies,
        const std::vector<std::string>& dependency_kinds_json,
        const std::vector<std::string>& actor_state_program_account_ids_hex,
        const std::string& fee_params_json,
        const bool dry_run
    ) {
        const SendOptions options(wallet_handle, fee_params_json, dry_run);
        if (!options.error().empty()) {
            return transferResultToJson(nullptr, std::string(method) + ": " + options.error());
        }

        if (dependency_kinds_json.size() != program_dependencies.size()) {
            fprintf(stderr, "%s: dependency_kinds_json size must match program_dependencies\n", method);
            return transferResultToJson(
                nullptr, std::string(method) + ": dependency_kinds_json size must match program_dependencies"
            );
        }

        ParsedProgramKind root{};
        if (!jsonToProgramKind(program_kind_json, &root)) {
            fprintf(stderr, "%s: invalid program_kind_json\n", method);
            return transferResultToJson(nullptr, std::string(method) + ": invalid program_kind_json");
        }
        // Native execution supplies no bytecode, so it can only be dispatched at a known address.
        if (program_elf.empty() && root.kind != FfiProgramKind::FfiProgramKind_ProgramDisclosed) {
            fprintf(stderr, "%s: an empty program_elf requires a disclosed kind\n", method);
            return transferResultToJson(
                nullptr, std::string(method) + ": an empty program_elf requires a disclosed kind"
            );
        }

        // The FFI picks the root as the entry whose account_id equals self_account_id, so shadow
        // dependencies (whose account_id is otherwise ignored) get one that never matches.
        const FfiBytes32 self_account_id = root.account_id;
        FfiBytes32 never_self{};
        for (int i = 0; i < 32; ++i)
            never_self.data[i] = static_cast<uint8_t>(~self_account_id.data[i]);

        std::vector<ParsedProgramKind> dependency_kinds(program_dependencies.size());
        for (size_t i = 0; i < program_dependencies.size(); ++i) {
            if (!jsonToProgramKind(dependency_kinds_json[i], &dependency_kinds[i])) {
                fprintf(stderr, "%s: invalid dependency_kinds_json[%zu]\n", method, i);
                return transferResultToJson(
                    nullptr, std::string(method) + ": invalid dependency_kinds_json[" + std::to_string(i) + "]"
                );
            }
            if (dependency_kinds[i].kind != FfiProgramKind::FfiProgramKind_ProgramShadow &&
                memcmp(dependency_kinds[i].account_id.data, self_account_id.data, 32) == 0) {
                fprintf(stderr, "%s: dependency %zu has the root's account_id\n", method, i);
                return transferResultToJson(
                    nullptr, std::string(method) + ": dependency " + std::to_string(i) + " has the root's account_id"
                );
            }
        }

        auto toFfiDependency =
            [](const std::vector<uint8_t>& elf, const ParsedProgramKind& parsed, const FfiBytes32& account_id) {
                FfiDependency dependency{};
                dependency.program.elf_data = elf.data();
                dependency.program.elf_size = static_cast<uintptr_t>(elf.size());
                dependency.account_id = account_id;
                dependency.kind = parsed.kind;
                dependency.program_header = parsed.program_header;
                dependency.membership_proof = parsed.membership_proof;
                return dependency;
            };

        std::vector<FfiDependency> programs;
        programs.reserve(program_dependencies.size() + 1);
        if (!program_elf.empty())
            programs.push_back(toFfiDependency(program_elf, root, self_account_id));
        for (size_t i = 0; i < program_dependencies.size(); ++i) {
            const ParsedProgramKind& parsed = dependency_kinds[i];
            const bool is_shadow = parsed.kind == FfiProgramKind::FfiProgramKind_ProgramShadow;
            programs.push_back(
                toFfiDependency(program_dependencies[i], parsed, is_shadow ? never_self : parsed.account_id)
            );
        }

        FfiProgramCatalog program_with_dependencies{};
        program_with_dependencies.programs = programs.data();
        program_with_dependencies.programs_size = static_cast<uintptr_t>(programs.size());

        std::vector<FfiAccountMention> mentions;
        std::string mentions_error;
        if (!buildAccountMentions(
                identities,
                actor_state_program_account_ids_hex,
                mentions,
                mentions_error
            )) {
            fprintf(stderr, "%s: %s\n", method, mentions_error.c_str());
            return transferResultToJson(nullptr, std::string(method) + ": " + mentions_error);
        }

        FfiTransactionResult result{};

        const FfiOperationError error = wallet_ffi_send_generic_private_transaction(
            wallet_handle,
            mentions.data(),
            static_cast<uintptr_t>(mentions.size()),
            static_cast<uintptr_t>(root_mention),
            message.data(),
            static_cast<uintptr_t>(message.size()),
            &program_with_dependencies,
            &result
        );

        if (error != FfiOperationError_Success) {
            fprintf(stderr, "%s: wallet FFI error %d\n", method, error);
            return transferResultToJson(nullptr, std::string(method) + ": wallet FFI error " + std::to_string(error));
        }
        std::string resultJson = genericTransactionResultToJson(&result, std::string());
        wallet_ffi_free_transaction_result(&result);
        return resultJson;
    }

} // namespace

LEZCoreModule::LEZCoreModule() = default;

LEZCoreModule::~LEZCoreModule() {
    if (walletHandle) {
        wallet_ffi_destroy(walletHandle);
        walletHandle = nullptr;
    }

    adoptSequencerStart(0);
    if (sequencerHandle || pendingStart) {
        stop_sequencer();
    }
}

// === Persistent locations ===

std::string LEZCoreModule::wallet_dir() {
    if (!isContextReady() || instancePersistencePath().empty())
        return LEZ_NO_WALLET_DIR;

    namespace fs = std::filesystem;
    const fs::path dir = fs::path(instancePersistencePath()) / "wallet";

    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec)
        return LEZ_NO_WALLET_DIR;

    return dir.string();
}

std::string LEZCoreModule::sequencer_dir() {
    if (!isContextReady() || instancePersistencePath().empty())
        return LEZ_NO_WALLET_DIR;

    namespace fs = std::filesystem;
    const fs::path dir = fs::path(instancePersistencePath()) / "sequencer";

    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec)
        return LEZ_NO_WALLET_DIR;

    return dir.string();
}

// === Account Management ===

std::string LEZCoreModule::create_account_public() {
    FfiBytes32 id{};
    const FfiOperationError error = wallet_ffi_create_account_public(walletHandle, &id);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "create_account_public: wallet FFI error %d\n", error);
        return {};
    }
    return bytes32ToHex(id);
}

std::string LEZCoreModule::create_account_private() {
    FfiBytes32 id{};
    const FfiOperationError error = wallet_ffi_create_account_private(walletHandle, &id);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "create_account_private: wallet FFI error %d\n", error);
        return {};
    }
    return bytes32ToHex(id);
}

LogosList LEZCoreModule::list_accounts() {
    LogosList result = nlohmann::json::array();
    FfiAccountList list{};
    const FfiOperationError error = wallet_ffi_list_accounts(walletHandle, &list);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "list_accounts: wallet FFI error %d\n", error);
        return result;
    }
    for (uintptr_t i = 0; i < list.count; ++i) {
        result.push_back(ffiAccountListEntryToJson(list.entries[i]));
    }
    wallet_ffi_free_account_list(&list);
    return result;
}

// === Account Queries ===

std::string LEZCoreModule::get_balance(const std::string& account_id_hex, const bool is_public) {
    FfiBytes32 id{};
    if (!hexToBytes32(account_id_hex, &id)) {
        fprintf(stderr, "get_balance: invalid account_id_hex\n");
        return {};
    }

    uint8_t balance[16] = {0};
    const FfiOperationError error = wallet_ffi_get_balance(walletHandle, &id, is_public, &balance);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "get_balance: wallet FFI error %d\n", error);
        return {};
    }
    // Return decimal string for UI display (balance is 16-byte little-endian u128).
    return balanceLe16ToDecimalString(balance);
}

std::string LEZCoreModule::get_account_public(const std::string& account_id_hex) {
    FfiBytes32 id{};
    if (!hexToBytes32(account_id_hex, &id)) {
        fprintf(stderr, "get_account_public: invalid account_id_hex\n");
        return {};
    }
    FfiAccount account{};
    const FfiOperationError error = wallet_ffi_get_account_public(walletHandle, &id, &account);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "get_account_public: wallet FFI error %d\n", error);
        return {};
    }
    std::string result = jsonToCompactString(ffiAccountToJson(account));
    wallet_ffi_free_account_data(&account);
    return result;
}

std::string LEZCoreModule::get_account_private(const std::string& account_id_hex) {
    FfiBytes32 id{};
    if (!hexToBytes32(account_id_hex, &id)) {
        fprintf(stderr, "get_account_private: invalid account_id_hex\n");
        return {};
    }
    FfiAccount account{};
    const FfiOperationError error = wallet_ffi_get_account_private(walletHandle, &id, &account);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "get_account_private: wallet FFI error %d\n", error);
        return {};
    }
    std::string result = jsonToCompactString(ffiAccountToJson(account));
    wallet_ffi_free_account_data(&account);
    return result;
}

std::string LEZCoreModule::get_public_account_initial_key(const std::string& account_id_hex) {
    FfiBytes32 id{};
    if (!hexToBytes32(account_id_hex, &id)) {
        fprintf(stderr, "get_public_account_initial_key: invalid account_id_hex\n");
        return {};
    }
    FfiSigningKeyState key{};
    const FfiOperationError error = wallet_ffi_get_public_account_initial_key(walletHandle, &id, &key);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "get_public_account_initial_key: wallet FFI error %d\n", error);
        return {};
    }
    // Schnorr is the only key type, so the commitment alone identifies the key.
    return bytes32ToHex(key.key_commitment);
}

std::string LEZCoreModule::get_private_account_keys(const std::string& account_id_hex) {
    FfiBytes32 id{};
    if (!hexToBytes32(account_id_hex, &id)) {
        fprintf(stderr, "get_private_account_keys: invalid account_id_hex\n");
        return {};
    }
    FfiPrivateAccountKeys keys{};
    const FfiOperationError error = wallet_ffi_get_private_account_keys(walletHandle, &id, &keys);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "get_private_account_keys: wallet FFI error %d\n", error);
        return {};
    }

    std::string result = ffiPrivateAccountKeysToJson(keys);
    primitives_ffi_free_private_account_keys(&keys);
    return result;
}

// === Account Encoding ===

std::string LEZCoreModule::account_id_to_base58(const std::string& account_id_hex) {
    FfiBytes32 id{};
    if (!hexToBytes32(account_id_hex, &id)) {
        fprintf(stderr, "account_id_to_base58: invalid account_id_hex\n");
        return {};
    }

    char* str = wallet_ffi_account_id_to_base58(&id);
    if (!str) {
        fprintf(stderr, "account_id_to_base58: wallet_ffi returned null\n");
        return {};
    }

    std::string value(str);
    primitives_ffi_free_cstring(str);
    return value;
}

std::string LEZCoreModule::account_id_from_base58(const std::string& base58_str) {
    FfiBytes32 id{};
    const FfiOperationError error = wallet_ffi_account_id_from_base58(base58_str.c_str(), &id);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "account_id_from_base58: wallet FFI error %d\n", error);
        return {};
    }
    return bytes32ToHex(id);
}

// === Blockchain Synchronisation ===

int64_t LEZCoreModule::sync_to_block(const int64_t block_id) {
    return wallet_ffi_sync_to_block(walletHandle, static_cast<uint64_t>(block_id));
}

int64_t LEZCoreModule::get_last_synced_block() {
    uint64_t block_id = 0;
    const FfiOperationError error = wallet_ffi_get_last_synced_block(walletHandle, &block_id);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "get_last_synced_block: wallet FFI error %d\n", error);
        return 0;
    }
    return static_cast<int64_t>(block_id);
}

int64_t LEZCoreModule::get_current_block_height() {
    uint64_t block_height = 0;
    const FfiOperationError error = wallet_ffi_get_current_block_height(walletHandle, &block_height);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "get_current_block_height: wallet FFI error %d\n", error);
        return 0;
    }
    return static_cast<int64_t>(block_height);
}

// === Operations ===

std::string LEZCoreModule::transfer_public(
    const std::string& from_hex,
    const std::string& to_hex,
    const std::string& amount_le16_hex,
    const std::string& fee_params_json,
    const bool dry_run
) {
    const SendOptions options(walletHandle, fee_params_json, dry_run);
    if (!options.error().empty()) {
        return transferResultToJson(nullptr, "transfer_public: " + options.error());
    }

    FfiBytes32 fromId{}, toId{};
    if (!hexToBytes32(from_hex, &fromId) || !hexToBytes32(to_hex, &toId)) {
        fprintf(stderr, "transfer_public: invalid account id hex\n");
        return transferResultToJson(nullptr, "transfer_public: invalid account id hex");
    }

    uint8_t amount[16];
    if (!hexToU128(amount_le16_hex, &amount)) {
        fprintf(stderr, "transfer_public: amount_le16_hex must be 32 hex characters (16 bytes)\n");
        return transferResultToJson(nullptr, "transfer_public: amount_le16_hex must be 32 hex characters (16 bytes)");
    }

    FfiTransferResult result{};
    const FfiOperationError error = wallet_ffi_transfer_public(walletHandle, &fromId, &toId, &amount, &result);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "transfer_public: wallet FFI error %d\n", error);
        return transferResultToJson(nullptr, "transfer_public: wallet FFI error " + std::to_string(error));
    }
    std::string resultJson = transferResultToJson(&result, std::string());
    wallet_ffi_free_transfer_result(&result);
    return resultJson;
}

std::string LEZCoreModule::transfer_shielded(
    const std::string& from_hex,
    const std::string& to_keys_json,
    const std::string& amount_le16_hex,
    const std::string& fee_params_json,
    const bool dry_run
) {
    const SendOptions options(walletHandle, fee_params_json, dry_run);
    if (!options.error().empty()) {
        return transferResultToJson(nullptr, "transfer_shielded: " + options.error());
    }

    FfiBytes32 fromId{};
    if (!hexToBytes32(from_hex, &fromId)) {
        fprintf(stderr, "transfer_shielded: invalid from account id hex\n");
        return transferResultToJson(nullptr, "transfer_shielded: invalid from account id hex");
    }

    FfiPrivateAccountKeys toKeys{};
    if (!jsonToFfiPrivateAccountKeys(to_keys_json, &toKeys)) {
        fprintf(stderr, "transfer_shielded: failed to parse to_keys_json\n");
        return transferResultToJson(nullptr, "transfer_shielded: failed to parse to_keys_json");
    }

    uint8_t amount[16];
    if (!hexToU128(amount_le16_hex, &amount)) {
        fprintf(stderr, "transfer_shielded: amount_le16_hex must be 32 hex characters (16 bytes)\n");
        primitives_ffi_free_private_account_keys(&toKeys);
        return transferResultToJson(nullptr, "transfer_shielded: amount_le16_hex must be 32 hex characters (16 bytes)");
    }

    // TODO: Add keycard support
    const char* key_path = nullptr;

    FfiTransferResult result{};
    const FfiOperationError error =
        wallet_ffi_transfer_shielded(walletHandle, &fromId, &toKeys, &amount, key_path, &result);
    primitives_ffi_free_private_account_keys(&toKeys);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "transfer_shielded: wallet FFI error %d\n", error);
        return transferResultToJson(nullptr, "transfer_shielded: wallet FFI error " + std::to_string(error));
    }
    std::string resultJson = transferResultToJson(&result, std::string());
    wallet_ffi_free_transfer_result(&result);
    return resultJson;
}

std::string LEZCoreModule::transfer_deshielded(
    const std::string& from_hex,
    const std::string& to_hex,
    const std::string& amount_le16_hex,
    const std::string& fee_params_json,
    const bool dry_run
) {
    const SendOptions options(walletHandle, fee_params_json, dry_run);
    if (!options.error().empty()) {
        return transferResultToJson(nullptr, "transfer_deshielded: " + options.error());
    }

    FfiBytes32 fromId{}, toId{};
    if (!hexToBytes32(from_hex, &fromId) || !hexToBytes32(to_hex, &toId)) {
        fprintf(stderr, "transfer_deshielded: invalid account id hex\n");
        return transferResultToJson(nullptr, "transfer_deshielded: invalid account id hex");
    }

    uint8_t amount[16];
    if (!hexToU128(amount_le16_hex, &amount)) {
        fprintf(stderr, "transfer_deshielded: amount_le16_hex must be 32 hex characters (16 bytes)\n");
        return transferResultToJson(
            nullptr, "transfer_deshielded: amount_le16_hex must be 32 hex characters (16 bytes)"
        );
    }

    FfiTransferResult result{};
    const FfiOperationError error = wallet_ffi_transfer_deshielded(walletHandle, &fromId, &toId, &amount, &result);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "transfer_deshielded: wallet FFI error %d\n", error);
        return transferResultToJson(nullptr, "transfer_deshielded: wallet FFI error " + std::to_string(error));
    }
    std::string resultJson = transferResultToJson(&result, std::string());
    wallet_ffi_free_transfer_result(&result);
    return resultJson;
}

std::string LEZCoreModule::transfer_private(
    const std::string& from_hex,
    const std::string& to_keys_json,
    const std::string& amount_le16_hex,
    const std::string& fee_params_json,
    const bool dry_run
) {
    const SendOptions options(walletHandle, fee_params_json, dry_run);
    if (!options.error().empty()) {
        return transferResultToJson(nullptr, "transfer_private: " + options.error());
    }

    FfiBytes32 fromId{};
    if (!hexToBytes32(from_hex, &fromId)) {
        fprintf(stderr, "transfer_private: invalid from account id hex\n");
        return transferResultToJson(nullptr, "transfer_private: invalid from account id hex");
    }

    FfiPrivateAccountKeys toKeys{};
    if (!jsonToFfiPrivateAccountKeys(to_keys_json, &toKeys)) {
        fprintf(stderr, "transfer_private: failed to parse to_keys_json\n");
        return transferResultToJson(nullptr, "transfer_private: failed to parse to_keys_json");
    }

    uint8_t amount[16];
    if (!hexToU128(amount_le16_hex, &amount)) {
        fprintf(stderr, "transfer_private: amount_le16_hex must be 32 hex characters (16 bytes)\n");
        primitives_ffi_free_private_account_keys(&toKeys);
        return transferResultToJson(nullptr, "transfer_private: amount_le16_hex must be 32 hex characters (16 bytes)");
    }

    FfiTransferResult result{};
    const FfiOperationError error =
        wallet_ffi_transfer_private(walletHandle, &fromId, &toKeys, &amount, &result);
    primitives_ffi_free_private_account_keys(&toKeys);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "transfer_private: wallet FFI error %d\n", error);
        return transferResultToJson(nullptr, "transfer_private: wallet FFI error " + std::to_string(error));
    }
    std::string resultJson = transferResultToJson(&result, std::string());
    wallet_ffi_free_transfer_result(&result);
    return resultJson;
}

std::string LEZCoreModule::transfer_shielded_owned(
    const std::string& from_hex,
    const std::string& to_hex,
    const std::string& amount_le16_hex,
    const std::string& fee_params_json,
    const bool dry_run
) {
    const SendOptions options(walletHandle, fee_params_json, dry_run);
    if (!options.error().empty()) {
        return transferResultToJson(nullptr, "transfer_shielded_owned: " + options.error());
    }

    FfiBytes32 fromId{}, toId{};
    if (!hexToBytes32(from_hex, &fromId) || !hexToBytes32(to_hex, &toId)) {
        fprintf(stderr, "transfer_shielded_owned: invalid account id hex\n");
        return transferResultToJson(nullptr, "transfer_shielded_owned: invalid account id hex");
    }

    uint8_t amount[16];
    if (!hexToU128(amount_le16_hex, &amount)) {
        fprintf(stderr, "transfer_shielded_owned: amount_le16_hex must be 32 hex characters (16 bytes)\n");
        return transferResultToJson(
            nullptr, "transfer_shielded_owned: amount_le16_hex must be 32 hex characters (16 bytes)"
        );
    }

    // ToDo: Add keycard support
    const char* key_path = nullptr;

    FfiTransferResult result{};
    const FfiOperationError error =
        wallet_ffi_transfer_shielded_owned(walletHandle, &fromId, &toId, &amount, key_path, &result);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "transfer_shielded_owned: wallet FFI error %d\n", error);
        return transferResultToJson(nullptr, "transfer_shielded_owned: wallet FFI error " + std::to_string(error));
    }
    std::string resultJson = transferResultToJson(&result, std::string());
    wallet_ffi_free_transfer_result(&result);
    return resultJson;
}

std::string LEZCoreModule::transfer_private_owned(
    const std::string& from_hex,
    const std::string& to_hex,
    const std::string& amount_le16_hex,
    const std::string& fee_params_json,
    const bool dry_run
) {
    const SendOptions options(walletHandle, fee_params_json, dry_run);
    if (!options.error().empty()) {
        return transferResultToJson(nullptr, "transfer_private_owned: " + options.error());
    }

    FfiBytes32 fromId{}, toId{};
    if (!hexToBytes32(from_hex, &fromId) || !hexToBytes32(to_hex, &toId)) {
        fprintf(stderr, "transfer_private_owned: invalid account id hex\n");
        return transferResultToJson(nullptr, "transfer_private_owned: invalid account id hex");
    }

    uint8_t amount[16];
    if (!hexToU128(amount_le16_hex, &amount)) {
        fprintf(stderr, "transfer_private_owned: amount_le16_hex must be 32 hex characters (16 bytes)\n");
        return transferResultToJson(
            nullptr, "transfer_private_owned: amount_le16_hex must be 32 hex characters (16 bytes)"
        );
    }

    FfiTransferResult result{};
    const FfiOperationError error = wallet_ffi_transfer_private_owned(walletHandle, &fromId, &toId, &amount, &result);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "transfer_private_owned: wallet FFI error %d\n", error);
        return transferResultToJson(nullptr, "transfer_private_owned: wallet FFI error " + std::to_string(error));
    }
    std::string resultJson = transferResultToJson(&result, std::string());
    wallet_ffi_free_transfer_result(&result);
    return resultJson;
}

// === Bridge (L1 Bedrock <-> L2) ===

std::string LEZCoreModule::bridge_withdraw(
    const std::string& from_hex,
    const std::string& bedrock_account_pk_hex,
    const uint64_t amount,
    const std::string& fee_params_json,
    const bool dry_run
) {
    const SendOptions options(walletHandle, fee_params_json, dry_run);
    if (!options.error().empty()) {
        return transferResultToJson(nullptr, "bridge_withdraw: " + options.error());
    }

    FfiBytes32 fromId{}, bedrockAccountPk{};
    if (!hexToBytes32(from_hex, &fromId) || !hexToBytes32(bedrock_account_pk_hex, &bedrockAccountPk)) {
        fprintf(stderr, "bridge_withdraw: invalid account id or bedrock account pk hex\n");
        return transferResultToJson(nullptr, "bridge_withdraw: invalid account id or bedrock account pk hex");
    }

    FfiTransferResult result{};
    const FfiOperationError error = wallet_ffi_bridge_withdraw(walletHandle, &fromId, amount, &bedrockAccountPk, &result);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "bridge_withdraw: wallet FFI error %d\n", error);
        return transferResultToJson(nullptr, "bridge_withdraw: wallet FFI error " + std::to_string(error));
    }
    std::string resultJson = transferResultToJson(&result, std::string());
    wallet_ffi_free_transfer_result(&result);
    return resultJson;
}

std::string LEZCoreModule::get_fee_state() {
    FfiFeeState state{};
    const FfiOperationError error = wallet_ffi_get_fee_state(walletHandle, &state);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "get_fee_state: wallet FFI error %d\n", error);
        return {};
    }
    return jsonToCompactString(feeStateToJson(state));
}

std::string LEZCoreModule::send_generic_public_transaction(
    const std::vector<std::string>& account_ids,
    const uint64_t root_mention,
    const std::vector<bool>& signing_requirements,
    const std::vector<uint8_t>& message,
    const std::string& payer_account_id_hex,
    const std::vector<std::string>& actor_state_program_account_ids_hex,
    const std::string& fee_params_json,
    const bool dry_run
) {
    const SendOptions options(walletHandle, fee_params_json, dry_run);
    if (!options.error().empty()) {
        return transferResultToJson(nullptr, "send_generic_public_transaction: " + options.error());
    }

    if (signing_requirements.size() != account_ids.size()) {
        fprintf(stderr, "send_generic_public_transaction: signing_requirements size must match account_ids\n");
        return transferResultToJson(
            nullptr, "send_generic_public_transaction: signing_requirements size must match account_ids"
        );
    }

    FfiBytes32 payer{};
    const FfiBytes32* payer_ptr = nullptr;
    if (!payer_account_id_hex.empty()) {
        if (!hexToBytes32(payer_account_id_hex, &payer)) {
            fprintf(stderr, "send_generic_public_transaction: invalid payer_account_id_hex\n");
            return transferResultToJson(nullptr, "send_generic_public_transaction: invalid payer_account_id_hex");
        }
        payer_ptr = &payer;
    }

    std::vector<FfiAccountIdentity> identities_resolved;
    identities_resolved.reserve(account_ids.size());
    auto free_identities = [&identities_resolved]() {
        for (FfiAccountIdentity& acc_identity : identities_resolved) {
            wallet_ffi_free_account_identity(&acc_identity);
        }
    };

    for (int i = 0; i < account_ids.size(); ++i) {
        FfiAccountIdentity acc_identity{};

        FfiBytes32 id{};
        if (!hexToBytes32(account_ids[i], &id)) {
            fprintf(stderr, "wallet_ffi_resolve_public_account: invalid account_id_hex");
            free_identities();
            return transferResultToJson(
                nullptr, std::string("wallet_ffi_resolve_public_account: invalid account_id_hex")
            );
        }

        FfiOperationError error = wallet_ffi_resolve_public_account(id, signing_requirements[i], &acc_identity);
        if (error != FfiOperationError_Success) {
            fprintf(stderr, "wallet_ffi_resolve_public_account failed for index %d: wallet FFI error %d\n", i, error);
            free_identities();
            return transferResultToJson(
                nullptr, std::string("wallet_ffi_resolve_public_account: wallet FFI error ") + std::to_string(error)
            );
        }
        identities_resolved.push_back(acc_identity);
    }

    std::vector<FfiAccountMention> mentions;
    std::string mentions_error;
    if (!buildAccountMentions(
            identities_resolved, actor_state_program_account_ids_hex, mentions, mentions_error
        )) {
        fprintf(stderr, "send_generic_public_transaction: %s\n", mentions_error.c_str());
        free_identities();
        return transferResultToJson(nullptr, "send_generic_public_transaction: " + mentions_error);
    }

    FfiTransactionResult result{};

    const FfiOperationError error = wallet_ffi_send_generic_public_transaction(
        walletHandle,
        mentions.data(),
        static_cast<uintptr_t>(mentions.size()),
        static_cast<uintptr_t>(root_mention),
        message.data(),
        static_cast<uintptr_t>(message.size()),
        payer_ptr,
        &result
    );

    free_identities();

    if (error != FfiOperationError_Success) {
        fprintf(stderr, "send_generic_public_transaction: wallet FFI error %d\n", error);
        return transferResultToJson(
            nullptr, std::string("send_generic_public_transaction: wallet FFI error ") + std::to_string(error)
        );
    }
    std::string resultJson = genericTransactionResultToJson(&result, std::string());
    wallet_ffi_free_transaction_result(&result);
    return resultJson;
}

std::string LEZCoreModule::send_generic_private_transaction(
    const std::vector<std::string>& account_ids,
    const uint64_t root_mention,
    const std::vector<uint8_t>& message,
    const std::vector<uint8_t>& program_elf,
    const std::string& program_kind_json,
    const std::vector<std::vector<uint8_t>>& program_dependencies,
    const std::vector<std::string>& dependency_kinds_json,
    const std::vector<std::string>& actor_state_program_account_ids_hex,
    const std::string& fee_params_json,
    const bool dry_run
) {
    PrivateSendAccounts accounts;
    std::string error;
    if (!resolveOwnedPrivateAccounts(walletHandle, account_ids, accounts, error)) {
        return transferResultToJson(nullptr, "send_generic_private_transaction: " + error);
    }

    return sendGenericPrivateTransaction(
        walletHandle,
        "send_generic_private_transaction",
        accounts.identities,
        root_mention,
        message,
        program_elf,
        program_kind_json,
        program_dependencies,
        dependency_kinds_json,
        actor_state_program_account_ids_hex,
        fee_params_json,
        dry_run
    );
}

std::string LEZCoreModule::send_generic_private_transaction_with_accounts(
    const std::vector<std::string>& accounts_json,
    const uint64_t root_mention,
    const std::vector<uint8_t>& message,
    const std::vector<uint8_t>& program_elf,
    const std::string& program_kind_json,
    const std::vector<std::vector<uint8_t>>& program_dependencies,
    const std::vector<std::string>& dependency_kinds_json,
    const std::vector<std::string>& actor_state_program_account_ids_hex,
    const std::string& fee_params_json,
    const bool dry_run
) {
    PrivateSendAccounts accounts;
    std::string error;
    for (size_t i = 0; i < accounts_json.size(); ++i) {
        std::string account_error;
        if (!resolveDescribedAccount(walletHandle, accounts_json[i], accounts, account_error)) {
            error = "accounts_json[" + std::to_string(i) + "] " + account_error;
            return transferResultToJson(nullptr, "send_generic_private_transaction: " + error);
        }
    }

    return sendGenericPrivateTransaction(
        walletHandle,
        "send_generic_private_transaction_with_accounts",
        accounts.identities,
        root_mention,
        message,
        program_elf,
        program_kind_json,
        program_dependencies,
        dependency_kinds_json,
        actor_state_program_account_ids_hex,
        fee_params_json,
        dry_run
    );
}

// clang-format off
std::string LEZCoreModule::send_program_deployment_transaction(const std::string& header_account_id_hex, const std::vector<std::string>& segment_account_ids_hex, const std::vector<uint8_t>& program_elf, bool immutable, const std::string& payer_account_id_hex, const std::string& fee_params_json, bool dry_run) {
    // clang-format on
    const SendOptions options(walletHandle, fee_params_json, dry_run);
    if (!options.error().empty()) {
        return transferResultToJson(nullptr, "send_program_deployment_transaction: " + options.error());
    }

    FfiBytes32 header{};
    if (!hexToBytes32(header_account_id_hex, &header)) {
        fprintf(stderr, "send_program_deployment_transaction: invalid header_account_id_hex\n");
        return transferResultToJson(nullptr, "send_program_deployment_transaction: invalid header_account_id_hex");
    }
    FfiBytes32 payer{};
    const FfiBytes32* payer_ptr = nullptr;
    if (!payer_account_id_hex.empty()) {
        if (!hexToBytes32(payer_account_id_hex, &payer)) {
            fprintf(stderr, "send_program_deployment_transaction: invalid payer_account_id_hex\n");
            return transferResultToJson(nullptr, "send_program_deployment_transaction: invalid payer_account_id_hex");
        }
        payer_ptr = &payer;
    }
    std::vector<FfiBytes32> segments(segment_account_ids_hex.size());
    for (size_t i = 0; i < segment_account_ids_hex.size(); ++i) {
        if (!hexToBytes32(segment_account_ids_hex[i], &segments[i])) {
            fprintf(stderr, "send_program_deployment_transaction: invalid segment_account_ids_hex[%zu]\n", i);
            return transferResultToJson(
                nullptr, "send_program_deployment_transaction: invalid segment_account_ids_hex"
            );
        }
    }

    FfiTransactionResult result{};
    const FfiOperationError error = wallet_ffi_program_loader_deploy(
        walletHandle,
        &header,
        segments.data(),
        static_cast<uintptr_t>(segments.size()),
        program_elf.data(),
        static_cast<uintptr_t>(program_elf.size()),
        immutable,
        payer_ptr,
        &result
    );

    if (error != FfiOperationError_Success) {
        fprintf(stderr, "send_program_deployment_transaction: wallet FFI error %d\n", error);
        return transferResultToJson(
            nullptr, std::string("send_program_deployment_transaction: wallet FFI error ") + std::to_string(error)
        );
    }
    std::string resultJson = genericTransactionResultToJson(&result, std::string());
    wallet_ffi_free_transaction_result(&result);
    return resultJson;
}

bool LEZCoreModule::poll_transaction_status(const std::string& tx_hash_hex) {
    FfiBytes32 tx_hash{};
    if (!hexToBytes32(tx_hash_hex, &tx_hash)) {
        fprintf(stderr, "poll_transaction_status: invalid tx_hash_hex\n");
        return false;
    }

    bool is_found = false;

    const FfiOperationError error = wallet_ffi_poll_transaction_status(walletHandle, tx_hash, &is_found);

    if (error != FfiOperationError_Success) {
        fprintf(stderr, "poll_transaction_status: wallet FFI error %d\n", error);
        return false;
    }

    return is_found;
}

// === Remote transaction lookups ===

namespace {

// Every lookup answer carries these, so a caller never mistakes a receipt for finality.
nlohmann::json lookupEnvelope(const std::string& status) {
    nlohmann::json out;
    out["status"] = status;
    out["tx_hash"] = nullptr;
    out["reported_by"] = "sequencer";
    out["finality"] = "unproven";
    out["error"] = nullptr;
    return out;
}

// Exactly 64 hex digits: no prefix, no whitespace. Anything looser is refused rather than guessed.
bool parseTxHash(const std::string& tx_hash_hex, FfiBytes32* out) {
    return isHex(tx_hash_hex, 64) && hexToBytes32(tx_hash_hex, out);
}

const char* lookupErrorKind(FfiOperationError error) {
    switch (error) {
    case FfiOperationError_NetworkError:
        return "transport";
    case FfiOperationError_SerializationError:
        return "decode";
    case FfiOperationError_QueryError:
        return "query";
    case FfiOperationError_NullPointer:
        return "wallet_unavailable";
    case FfiOperationError_SequencerNotReady:
        return "not_ready";
    case FfiOperationError_InconsistentResponse:
        return "inconsistent";
    default:
        return "internal";
    }
}

std::string lookupError(nlohmann::json out, const char* method, const std::string& kind, int ffi_error) {
    nlohmann::json error;
    error["kind"] = kind;
    if (ffi_error >= 0) {
        error["ffi_error"] = ffi_error;
        error["message"] = std::string(method) + ": wallet FFI error " + std::to_string(ffi_error);
    } else {
        error["ffi_error"] = nullptr;
        error["message"] = std::string(method) + ": " + kind;
    }
    out["status"] = "error";
    out["error"] = error;
    fprintf(stderr, "%s\n", error["message"].get<std::string>().c_str());
    return jsonToCompactString(out);
}

} // namespace

std::string LEZCoreModule::get_transaction_by_hash(const std::string& tx_hash_hex) {
    constexpr const char* method = "get_transaction_by_hash";
    nlohmann::json out = lookupEnvelope("not_found");
    out["block_id"] = nullptr;
    out["transaction"] = nullptr;

    FfiBytes32 tx_hash{};
    if (!parseTxHash(tx_hash_hex, &tx_hash)) {
        return lookupError(out, method, "invalid_hash", -1);
    }
    out["tx_hash"] = bytes32ToHex(tx_hash);

    FfiTransactionLookup lookup{};

    // The FFI owns the nested allocation. Release it on
    // every return path, including JSON conversion exceptions.
    struct LookupGuard {
        FfiTransactionLookup& value;

        ~LookupGuard() {
            wallet_ffi_free_transaction_lookup(&value);
        }
    } guard{lookup};
    const FfiOperationError error = wallet_ffi_get_transaction(walletHandle, tx_hash, &lookup);
    if (error != FfiOperationError_Success) {
        return lookupError(out, method, lookupErrorKind(error), static_cast<int>(error));
    }
    if (lookup.found != (lookup.transaction != nullptr)) {
        return lookupError(out, method, "internal", -1);
    }
    if (lookup.found) {
        out["status"] = "found";
        out["block_id"] = u64ToString(lookup.block_id);
        out["transaction"] = ffiTransactionToJson(*lookup.transaction);
    }
    return jsonToCompactString(out);
}

std::string LEZCoreModule::get_transaction_receipt(const std::string& tx_hash_hex) {
    constexpr const char* method = "get_transaction_receipt";
    nlohmann::json out = lookupEnvelope("unknown");
    out["fee_exempt"] = false;
    out["receipt"] = nullptr;

    FfiBytes32 tx_hash{};
    if (!parseTxHash(tx_hash_hex, &tx_hash)) {
        return lookupError(out, method, "invalid_hash", -1);
    }
    out["tx_hash"] = bytes32ToHex(tx_hash);

    FfiTransactionReceiptLookup lookup{};
    const FfiOperationError error = wallet_ffi_get_transaction_receipt(walletHandle, tx_hash, &lookup);
    if (error != FfiOperationError_Success) {
        return lookupError(out, method, lookupErrorKind(error), static_cast<int>(error));
    }
    switch (rawEnum(lookup.status)) {
    case FfiReceiptStatus_Unknown:
        return jsonToCompactString(out);
    case FfiReceiptStatus_Applied:
        out["status"] = "applied";
        break;
    case FfiReceiptStatus_Reverted:
        out["status"] = "reverted";
        break;
    default:
        return lookupError(out, method, "internal", -1);
    }
    out["fee_exempt"] = lookup.fee_exempt;
    out["receipt"] = ffiReceiptToJson(lookup.receipt);
    return jsonToCompactString(out);
}

// === Remote block and chain-head discovery (T32-U2) ===

struct LEZCoreModule::ChainHistory {
    chain_checkpoints::OrderedChainCheckpoints ordered;
};

namespace {

// Async lookup timeout, including zone queries and retries.
constexpr uint64_t kChainLookupDeadlineMs = 30000;

using OwnedBlockLookup = FfiOwned<FfiBlockLookup, wallet_ffi_free_block_lookup>;

// Exactly a u64 in decimal: no sign, whitespace, leading zeros or exponent.
bool parseBlockId(const std::string& text, uint64_t* out) {
    if (text.empty() || text.size() > 20 || (text.size() > 1 && text[0] == '0')) {
        return false;
    }
    uint64_t value = 0;
    for (const char c : text) {
        if (c < '0' || c > '9') {
            return false;
        }
        const uint64_t digit = static_cast<uint64_t>(c - '0');
        if (value > (UINT64_MAX - digit) / 10) {
            return false;
        }
        value = value * 10 + digit;
    }
    *out = value;
    return true;
}

const char* chainErrorKind(FfiOperationError error) {
    switch (error) {
    case FfiOperationError_InvalidArgument:
        return "invalid_argument";
    default:
        return lookupErrorKind(error);
    }
}

nlohmann::json chainEnvelope(const std::string& status) {
    nlohmann::json out = lookupEnvelope(status);
    out.erase("tx_hash");
    out["finality_source"] = "sequencer_reported";
    out["provenance"] = nullptr;
    out["checkpoint"] = nullptr;
    return out;
}

std::string chainError(nlohmann::json out, const char* method, FfiOperationError error, const FfiChainViolation& violation) {
    const std::string kind = chainErrorKind(error);
    out["status"] = "error";
    nlohmann::json detail;
    detail["kind"] = kind;
    detail["ffi_error"] = static_cast<int>(error);
    detail["message"] = std::string(method) + ": wallet FFI error " + std::to_string(static_cast<int>(error));
    detail["violation"] = error == FfiOperationError_InconsistentResponse ? nlohmann::json(chainViolationName(violation))
                                                                          : nlohmann::json(nullptr);
    out["error"] = detail;
    fprintf(stderr, "%s\n", detail["message"].get<std::string>().c_str());
    return jsonToCompactString(out);
}

std::string localError(nlohmann::json out, const char* method, const std::string& kind) {
    out["status"] = "error";
    out["error"] = {{"kind", kind},
                    {"ffi_error", nullptr},
                    {"message", std::string(method) + ": " + kind},
                    {"violation", nullptr}};
    fprintf(stderr, "%s: %s\n", method, kind.c_str());
    return jsonToCompactString(out);
}

chain_checkpoints::Bytes32 toBytes(const FfiBytes32& bytes) {
    chain_checkpoints::Bytes32 out{};
    std::copy(std::begin(bytes.data), std::end(bytes.data), out.begin());
    return out;
}

bool reportedStatus(const FfiBedrockStatus& status, chain_checkpoints::ReportedStatus* out) {
    switch (rawEnum(status)) {
    case FfiBedrockStatus_Pending:
        *out = chain_checkpoints::ReportedStatus::Pending;
        return true;
    case FfiBedrockStatus_Safe:
        *out = chain_checkpoints::ReportedStatus::Safe;
        return true;
    case FfiBedrockStatus_Finalized:
        *out = chain_checkpoints::ReportedStatus::Finalized;
        return true;
    }
    return false;
}

chain_checkpoints::Observation observationOf(const FfiChainProvenance& provenance, uint64_t block_id) {
    chain_checkpoints::Observation observation;
    observation.zone_id = toBytes(provenance.endpoint_zone_id);
    // Endpoint identity does not bind a block to that zone.
    observation.zone_verified = false;
    observation.endpoint_id = toBytes(provenance.endpoint_id);
    observation.block_id = block_id;
    return observation;
}

// Checks one observation against the history; a violation ends the call as an error that names
// both the recorded and the observed block, and the reply carries no block data.
bool checkpointVerdict(nlohmann::json& out, const char* method, const chain_checkpoints::Verdict& verdict,
                       const chain_checkpoints::Observation& observation, std::string* error_reply) {
    nlohmann::json checkpoint;
    checkpoint["verdict"] = chain_checkpoints::verdictName(verdict.kind);
    checkpoint["finalized_watermark"] =
        verdict.watermark ? nlohmann::json(u64ToString(*verdict.watermark)) : nlohmann::json(nullptr);
    if (verdict.kind != chain_checkpoints::VerdictKind::FinalityViolation) {
        out["checkpoint"] = checkpoint;
        return true;
    }
    checkpoint["reason"] = verdict.reason;
    checkpoint["block_id"] = u64ToString(observation.block_id);
    checkpoint["observed"] = {{"present", observation.present},
                              {"hash", observation.present ? nlohmann::json(bytesToHex(observation.hash.data(), 32))
                                                           : nlohmann::json(nullptr)},
                              {"endpoint_id", bytesToHex(observation.endpoint_id.data(), 32)}};
    checkpoint["recorded"] =
        verdict.recorded ? nlohmann::json({{"hash", bytesToHex(verdict.recorded->hash.data(), 32)},
                                           {"endpoint_id", bytesToHex(verdict.recorded->endpoint_id.data(), 32)}})
                         : nlohmann::json(nullptr);
    out["checkpoint"] = checkpoint;
    out["status"] = "error";
    out["error"] = {{"kind", "finality_violation"},
                    {"ffi_error", nullptr},
                    {"message", std::string(method) + ": finality violation: " + verdict.reason},
                    {"violation", nullptr}};
    fprintf(stderr, "%s: finality violation: %s\n", method, verdict.reason.c_str());
    *error_reply = jsonToCompactString(out);
    return false;
}

} // namespace

std::shared_ptr<LEZCoreModule::ChainHistory> LEZCoreModule::chainHistory() {
    std::lock_guard<std::mutex> lock(chainHistoryMutex);
    if (!chainHistoryState) {
        chainHistoryState = std::make_shared<ChainHistory>();
    }
    return chainHistoryState;
}

uint64_t LEZCoreModule::chainGeneration() {
    return chainHistory()->ordered.beginObservation();
}

chain_checkpoints::Verdict LEZCoreModule::observeBlock(const chain_checkpoints::Observation& observation,
                                                       uint64_t started_generation) {
    return chainHistory()->ordered.observe(observation, started_generation);
}

chain_checkpoints::Verdict LEZCoreModule::observeEmptyChain(const chain_checkpoints::Bytes32& zone_id,
                                                            bool zone_verified,
                                                            const chain_checkpoints::Bytes32& endpoint_id,
                                                            uint64_t started_generation) {
    return chainHistory()->ordered.observeEmptyChain(zone_id, zone_verified, endpoint_id, started_generation);
}

std::string LEZCoreModule::get_chain_head() {
    constexpr const char* method = "get_chain_head";
    nlohmann::json out = chainEnvelope("empty");
    out["head"] = nullptr;
    const uint64_t started_generation = chainGeneration();

    FfiChainHead head{};
    const FfiOperationError error = wallet_ffi_get_chain_head(walletHandle, kChainLookupDeadlineMs, &head);
    if (error != FfiOperationError_Success) {
        return chainError(out, method, error, head.violation);
    }
    if (rawEnum(head.provenance.block_zone_binding) != FfiZoneBinding_Unbound) {
        return localError(out, method, "internal");
    }
    out["provenance"] = chainProvenanceToJson(head.provenance);
    switch (rawEnum(head.status)) {
    case FfiChainHeadStatus_Empty: {
        const auto verdict = observeEmptyChain(
            toBytes(head.provenance.endpoint_zone_id), false,
            toBytes(head.provenance.endpoint_id), started_generation);
        std::string error_reply;
        if (!checkpointVerdict(out, method, verdict, observationOf(head.provenance, 0), &error_reply)) {
            return error_reply;
        }
        if (verdict.kind == chain_checkpoints::VerdictKind::Unordered) {
            out["status"] = "unsettled";
        }
        return jsonToCompactString(out);
    }
    case FfiChainHeadStatus_Unsettled:
        out["status"] = "unsettled";
        return jsonToCompactString(out);
    case FfiChainHeadStatus_Present:
        break;
    default:
        return localError(out, method, "internal");
    }

    nlohmann::json header;
    chain_checkpoints::Observation observation = observationOf(head.provenance, head.head.header.block_id);
    if (!blockHeaderViewToJson(head.head, &header) || !reportedStatus(head.head.bedrock_status, &observation.status)) {
        return localError(out, method, "internal");
    }
    observation.present = true;
    observation.hash = toBytes(head.head.header.hash);
    std::string error_reply;
    const auto verdict = observeBlock(observation, started_generation);
    if (!checkpointVerdict(out, method, verdict, observation, &error_reply)) {
        return error_reply;
    }
    if (verdict.kind == chain_checkpoints::VerdictKind::Unordered) {
        out["status"] = "unsettled";
        return jsonToCompactString(out);
    }
    out["status"] = "present";
    out["head"] = header;
    return jsonToCompactString(out);
}

std::string LEZCoreModule::get_block_header(const std::string& block_id) {
    constexpr const char* method = "get_block_header";
    nlohmann::json out = chainEnvelope("not_found");
    out["block_id"] = nullptr;
    out["header"] = nullptr;

    uint64_t id = 0;
    if (!parseBlockId(block_id, &id)) {
        return localError(out, method, "invalid_block_id");
    }
    out["block_id"] = u64ToString(id);
    const uint64_t started_generation = chainGeneration();

    FfiBlockHeaderLookup lookup{};
    const FfiOperationError error = wallet_ffi_get_block_header(walletHandle, id, kChainLookupDeadlineMs, &lookup);
    if (error != FfiOperationError_Success) {
        return chainError(out, method, error, lookup.violation);
    }
    if (rawEnum(lookup.provenance.block_zone_binding) != FfiZoneBinding_Unbound) {
        return localError(out, method, "internal");
    }
    out["provenance"] = chainProvenanceToJson(lookup.provenance);

    chain_checkpoints::Observation observation = observationOf(lookup.provenance, id);
    nlohmann::json header;
    if (lookup.found) {
        if (!blockHeaderViewToJson(lookup.view, &header) || !reportedStatus(lookup.view.bedrock_status, &observation.status)) {
            return localError(out, method, "internal");
        }
        observation.present = true;
        observation.hash = toBytes(lookup.view.header.hash);
    }
    std::string error_reply;
    const auto verdict = observeBlock(observation, started_generation);
    if (!checkpointVerdict(out, method, verdict, observation, &error_reply)) {
        return error_reply;
    }
    if (verdict.kind == chain_checkpoints::VerdictKind::Unordered) {
        out["status"] = "unsettled";
        return jsonToCompactString(out);
    }
    if (lookup.found) {
        out["status"] = "found";
        out["header"] = header;
    }
    return jsonToCompactString(out);
}

std::string LEZCoreModule::get_block(const std::string& block_id) {
    constexpr const char* method = "get_block";
    nlohmann::json out = chainEnvelope("not_found");
    out["block_id"] = nullptr;
    out["block"] = nullptr;

    uint64_t id = 0;
    if (!parseBlockId(block_id, &id)) {
        return localError(out, method, "invalid_block_id");
    }
    out["block_id"] = u64ToString(id);
    const uint64_t started_generation = chainGeneration();

    OwnedBlockLookup lookup;
    const FfiOperationError error = wallet_ffi_get_block(walletHandle, id, kChainLookupDeadlineMs, &lookup.value);
    if (error != FfiOperationError_Success) {
        return chainError(out, method, error, lookup.value.violation);
    }
    if (rawEnum(lookup.value.provenance.block_zone_binding) != FfiZoneBinding_Unbound) {
        return localError(out, method, "internal");
    }
    out["provenance"] = chainProvenanceToJson(lookup.value.provenance);
    if (lookup.value.found != (lookup.value.block != nullptr)) {
        return localError(out, method, "internal");
    }

    chain_checkpoints::Observation observation = observationOf(lookup.value.provenance, id);
    nlohmann::json block;
    if (lookup.value.found) {
        const FfiBlock& ffi_block = *lookup.value.block;
        if (!ffiVerifiedBlockToJson(ffi_block, lookup.value.roles, &block) ||
            !reportedStatus(ffi_block.bedrock_status, &observation.status)) {
            return localError(out, method, "internal");
        }
        observation.present = true;
        observation.hash = toBytes(ffi_block.header.hash);
    }
    std::string error_reply;
    const auto verdict = observeBlock(observation, started_generation);
    if (!checkpointVerdict(out, method, verdict, observation, &error_reply)) {
        return error_reply;
    }
    if (verdict.kind == chain_checkpoints::VerdictKind::Unordered) {
        out["status"] = "unsettled";
        return jsonToCompactString(out);
    }
    if (lookup.value.found) {
        out["status"] = "found";
        out["block"] = block;
    }
    return jsonToCompactString(out);
}

std::string LEZCoreModule::get_transaction_inclusion(const std::string& tx_hash_hex) {
    constexpr const char* method = "get_transaction_inclusion";
    nlohmann::json out = chainEnvelope("not_found");
    out["tx_hash"] = nullptr;
    out["block"] = nullptr;
    out["bedrock_status"] = nullptr;
    out["position"] = nullptr;
    out["role"] = nullptr;
    out["outcome"] = nullptr;
    out["fee_exempt"] = false;
    out["receipt"] = nullptr;

    FfiBytes32 tx_hash{};
    if (!parseTxHash(tx_hash_hex, &tx_hash)) {
        return localError(out, method, "invalid_hash");
    }
    out["tx_hash"] = bytes32ToHex(tx_hash);
    const uint64_t started_generation = chainGeneration();

    FfiTransactionInclusion inclusion{};
    const FfiOperationError error =
        wallet_ffi_get_transaction_inclusion(walletHandle, tx_hash, kChainLookupDeadlineMs, &inclusion);
    if (error != FfiOperationError_Success) {
        return chainError(out, method, error, inclusion.violation);
    }
    if (rawEnum(inclusion.provenance.block_zone_binding) != FfiZoneBinding_Unbound) {
        return localError(out, method, "internal");
    }
    out["provenance"] = chainProvenanceToJson(inclusion.provenance);
    switch (rawEnum(inclusion.status)) {
    case FfiInclusionStatus_NotFound:
        return jsonToCompactString(out);
    case FfiInclusionStatus_Unsettled:
        out["status"] = "unsettled";
        return jsonToCompactString(out);
    case FfiInclusionStatus_Found:
        break;
    default:
        return localError(out, method, "internal");
    }

    const char* role = transactionRoleName(inclusion.role);
    const char* status = bedrockStatusName(inclusion.bedrock_status);
    chain_checkpoints::Observation observation = observationOf(inclusion.provenance, inclusion.block_id);
    if (!role || !status || !reportedStatus(inclusion.bedrock_status, &observation.status)) {
        return localError(out, method, "internal");
    }
    const char* outcome = nullptr;
    switch (rawEnum(inclusion.receipt.status)) {
    case FfiReceiptStatus_Applied:
        outcome = "applied";
        break;
    case FfiReceiptStatus_Reverted:
        outcome = "reverted";
        break;
    case FfiReceiptStatus_Unknown:
        outcome = "none";
        break;
    default:
        return localError(out, method, "internal");
    }
    observation.present = true;
    observation.hash = toBytes(inclusion.block_hash);
    std::string error_reply;
    const auto verdict = observeBlock(observation, started_generation);
    if (!checkpointVerdict(out, method, verdict, observation, &error_reply)) {
        return error_reply;
    }
    if (verdict.kind == chain_checkpoints::VerdictKind::Unordered) {
        out["status"] = "unsettled";
        return jsonToCompactString(out);
    }
    out["status"] = "found";
    out["block"] = {{"block_id", u64ToString(inclusion.block_id)}, {"hash", bytes32ToHex(inclusion.block_hash)}};
    out["bedrock_status"] = status;
    out["position"] = u64ToString(inclusion.position);
    out["role"] = role;
    out["outcome"] = outcome;
    if (rawEnum(inclusion.receipt.status) != FfiReceiptStatus_Unknown) {
        out["fee_exempt"] = inclusion.receipt.fee_exempt;
        out["receipt"] = ffiReceiptToJson(inclusion.receipt.receipt);
    }
    return jsonToCompactString(out);
}

// === Wallet Lifecycle ===

// Both pass `json_args` through: core_ffi parses it, refusing unknown fields, and logs why.

std::string LEZCoreModule::setup_sequencer(const std::string& home, const std::string& json_args) {
    const std::string effective_home = home.empty() ? sequencer_dir() : home;
    if (effective_home == LEZ_NO_WALLET_DIR) {
        fprintf(stderr, "setup_sequencer: no home given, and no instance persistence path to default to\n");
        return {};
    }

    FfiBytes32 channel_public_key{};
    const FfiOperationError error =
        sequencer_ffi_setup(effective_home.c_str(), json_args.c_str(), &channel_public_key);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "setup_sequencer: sequencer FFI error %d\n", error);
        return {};
    }
    return bytes32ToHex(channel_public_key);
}

bool LEZCoreModule::is_sequencer_set_up(const std::string& home) {
    const std::string effective_home = home.empty() ? sequencer_dir() : home;
    if (effective_home == LEZ_NO_WALLET_DIR)
        return false;
    // `sequencer_service`'s CONFIG_FILE: setup writes it last, after the keys, and refuses a home
    // that has it, so its presence is what "set up" means. An interrupted setup leaves it absent,
    // and running setup again keeps the existing channel signing key.
    std::error_code ec;
    return std::filesystem::exists(std::filesystem::path(effective_home) / "sequencer_config.json", ec);
}

// `sequencer_ffi_start_sequencer` returns only once the sequencer is up, which takes as long as the
// Bedrock node needs to answer, and it cannot be cancelled. So it runs on its own thread.
struct LEZCoreModule::SequencerStart {
    std::mutex mutex;
    std::condition_variable finished_cv;
    bool finished = false;
    // Set by a stop that came first: stop the sequencer as soon as it is up.
    bool abandoned = false;
    InitializedSequencerServiceFFIResult result{};
};

namespace {
    // How long start_sequencer waits for the start itself, so a bad config or a locked storage is
    // still reported by its return code and a sequencer with a node at hand is up on return.
    constexpr int64_t kStartGraceMs = 1000;
} // namespace

void LEZCoreModule::adoptSequencerStart(const int64_t wait_ms) {
    if (!pendingStart) {
        return;
    }
    {
        std::unique_lock<std::mutex> lock(pendingStart->mutex);
        const bool finished = pendingStart->finished_cv.wait_for(
            lock, std::chrono::milliseconds(wait_ms), [this] { return pendingStart->finished; }
        );
        if (!finished) {
            return;
        }
        sequencerHandle = pendingStart->result.value;
        if (sequencerHandle) {
            lastStartError = 0;
        } else {
            // A null sequencer is a failure whatever the code says.
            const FfiOperationError error = pendingStart->result.error;
            lastStartError = error != FfiOperationError_Success ? error : FfiOperationError_InternalError;
        }
    }
    pendingStart.reset();
    if (!sequencerHandle) {
        fprintf(stderr, "start_sequencer: sequencer_ffi_start_sequencer returned null\n");
    }
}

bool LEZCoreModule::sequencerStartInFlight() {
    adoptSequencerStart(0);
    if (pendingStart) {
        return true;
    }
    if (abandonedStart) {
        const std::lock_guard<std::mutex> lock(abandonedStart->mutex);
        if (!abandonedStart->finished) {
            return true;
        }
    }
    abandonedStart.reset();
    return false;
}

int64_t LEZCoreModule::start_sequencer(const std::string& home, const std::string& json_args) {
    adoptSequencerStart(0);
    if (sequencerHandle || pendingStart) {
        fprintf(stderr, "start_sequencer: sequencer is already started\n");
        return {};
    }
    if (sequencerStartInFlight()) {
        fprintf(stderr, "start_sequencer: the previous start has not finished stopping\n");
        return FfiOperationError_RuntimeError;
    }

    const std::string effective_home = home.empty() ? sequencer_dir() : home;
    if (effective_home == LEZ_NO_WALLET_DIR) {
        fprintf(stderr, "start_sequencer: no home given, and no instance persistence path to default to\n");
        return FfiOperationError_InvalidArgument;
    }

    lastStartError = 0;
    pendingStart = std::make_shared<SequencerStart>();
    std::thread([start = pendingStart, effective_home, json_args] {
        // Null runtime: the sequencer creates and owns one.
        const InitializedSequencerServiceFFIResult result =
            sequencer_ffi_start_sequencer(nullptr, effective_home.c_str(), json_args.c_str());
        const std::lock_guard<std::mutex> lock(start->mutex);
        if (start->abandoned && result.value) {
            sequencer_ffi_stop_sequencer(result.value);
        } else {
            start->result = result;
        }
        start->finished = true;
        start->finished_cv.notify_all();
    }).detach();

    adoptSequencerStart(kStartGraceMs);
    return lastStartError;
}

bool LEZCoreModule::sequencer_is_healthy() {
    adoptSequencerStart(0);
    return sequencerHandle && sequencer_ffi_is_healthy(sequencerHandle);
}

int64_t LEZCoreModule::stop_sequencer() {
    if (pendingStart) {
        std::unique_lock<std::mutex> lock(pendingStart->mutex);
        if (!pendingStart->finished) {
            pendingStart->abandoned = true;
            lock.unlock();
            abandonedStart = std::move(pendingStart);
            pendingStart.reset();
            return FfiOperationError_Success;
        }
    }
    adoptSequencerStart(0);
    lastStartError = 0;

    if (!sequencerHandle) {
        fprintf(stderr, "stop_sequencer: attempting to stop null pointer\n");
        return FfiOperationError_InternalError;
    }

    FfiOperationError stop_result = sequencer_ffi_stop_sequencer(sequencerHandle);

    sequencerHandle = nullptr;

    return stop_result;
}

void LEZCoreModule::init_logger(const std::string& level) {
    sequencer_ffi_init_logger(level.c_str());
}

std::string LEZCoreModule::create_new(
    const std::string& config_path,
    const std::string& storage_path,
    const std::string& password,
    bool force_rpc
) {
    adoptSequencerStart(0);
    if (walletHandle) {
        fprintf(stderr, "create_new: wallet is already open\n");
        return {};
    }

    FfiCreateWalletOutput create_output;
    
    if (force_rpc) {
        create_output = wallet_ffi_create_new(config_path.c_str(), storage_path.c_str(), password.c_str(), nullptr);
    } else if (sequencerHandle) {
        create_output = wallet_ffi_create_new(config_path.c_str(), storage_path.c_str(), password.c_str(), sequencerHandle);
    } else {
        fprintf(stderr, "create_new: sequencer is not started, and RPC is not enforced\n");
        return {};
    }
        
    if (!create_output.wallet) {
        fprintf(stderr, "create_new: wallet_ffi_create_new returned null\n");
        return {};
    }

    walletHandle = create_output.wallet;
    std::string mnemonic(create_output.mnemonic);

    primitives_ffi_free_cstring(create_output.mnemonic);

    return mnemonic;
}

int64_t LEZCoreModule::restore_storage(const std::string& mnemonic, uint64_t depth) {
    const FfiOperationError error = wallet_ffi_restore_data(walletHandle, mnemonic.c_str(), static_cast<uint32_t>(depth));
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "restore_storage: wallet FFI error %d\n", error);
        return error;
    }

    return FfiOperationError_Success;
}

int64_t LEZCoreModule::reset_storage(const std::string& config_path, bool clean_wallet_data) {
    if (sequencerStartInFlight()) {
        fprintf(stderr, "reset_storage: a sequencer start is still running and holds the storage\n");
        return FfiOperationError_RuntimeError;
    }
    // Clean wallet data first, if it was opened and needs to be cleaned, for example for channel id change.
    if (walletHandle && clean_wallet_data) {
        std::error_code ec;
        const std::filesystem::path storage = wallet_dir();
        const std::filesystem::path store = storage / ("storage.json");
        const std::uintmax_t removed = std::filesystem::remove_all(store, ec);
        if (ec) {
            fprintf(stderr, "reset_storage: failed to remove %s: %s\n", store.string().c_str(), ec.message().c_str());
            return -1;
        }
    }

    // No need to stop non-running sequencer.
    if (sequencerHandle) {
        // Stop first so RocksDB is closed before its files are deleted
        const int64_t stop_code = stop_sequencer();
        if (stop_code != 0) {
            fprintf(stderr, "reset_storage: could not stop sequencer before wiping storage, stop_code: %d\n", static_cast<int>(stop_code));
            return stop_code;
        }
    }

    // FFI stores RocksDB at <storage>/rocksdb-{channel_id}
    const std::filesystem::path storage = sequencer_dir();
    std::string channel_id;
    try {
        std::ifstream in(config_path);
        if (!in) {
            fprintf(stderr, "reset_storage: could not open config %s\n", config_path.c_str());
            return -1;
        }
        channel_id = nlohmann::json::parse(in).at("bedrock_config").at("channel_id").get<std::string>();
    } catch (const std::exception& e) {
        fprintf(stderr, "reset_storage: could not read channel_id from config: %s\n", e.what());
        return -1;
    }
    // A channel id is a 32-byte hex string. Validate before building a path so a
    // malformed/edited config can't inject separators ("../", absolute paths) and
    // make remove_all escape the storage dir.
    if (!isHex(channel_id, 64)) {
        fprintf(stderr, "reset_storage: config channel_id is not a 64-char hex string; refusing to build a wipe path");
        return -1;
    }

    const std::filesystem::path store = storage / ("rocksdb-" + channel_id);
    std::error_code ec;
    // remove_all returns the number of entries removed and only sets `ec` on a real
    // error; a missing store removes 0 with no error. No exists() pre-check — that
    // would mask an IO/permission error as a successful "nothing to wipe".
    const std::uintmax_t removed = std::filesystem::remove_all(store, ec);
    if (ec) {
        fprintf(stderr, "reset_storage: failed to remove %s: %s\n", store.string().c_str(), ec.message().c_str());
        return -1;
    }
    return 0;
}

int64_t LEZCoreModule::open(
    const std::string& config_path,
    const std::string& storage_path,
    const std::string& password,
    bool force_rpc
) {
    adoptSequencerStart(0);
    if (walletHandle) {
        fprintf(stderr, "open: wallet is already open\n");
        return FfiOperationError_InternalError;
    }

    FfiOperationError error;

    if (force_rpc) {
        error = wallet_ffi_open(config_path.c_str(), storage_path.c_str(), nullptr, password.c_str(), &walletHandle);
    } else if (sequencerHandle) {
        error = wallet_ffi_open(config_path.c_str(), storage_path.c_str(), sequencerHandle, password.c_str(), &walletHandle);
    } else {
        fprintf(stderr, "open: sequencer is not started, and RPC is not enforced\n");
        return FfiOperationError_InternalError;
    }

    if (error != FfiOperationError_Success) {
        fprintf(stderr, "open: wallet_ffi_open FFI error %d\n", error);
        return error;
    }

    return FfiOperationError_Success;
}

int64_t LEZCoreModule::save() {
    return wallet_ffi_save(walletHandle);
}

// === Configuration ===

std::string LEZCoreModule::get_sequencer_addr() {
    char* addr = wallet_ffi_get_sequencer_addr(walletHandle);
    if (!addr) {
        fprintf(stderr, "get_sequencer_addr: wallet_ffi returned null\n");
        return {};
    }

    std::string value(addr);
    primitives_ffi_free_cstring(addr);
    return value;
}

// === Labels ===

bool LEZCoreModule::check_label_available(const std::string& label) {
    const char* label_c = label.c_str();

    LabelAvailability label_check = wallet_ffi_check_label_available(walletHandle, label_c);

    if (label_check.error != FfiOperationError_Success) {
        fprintf(stderr, "check_label_available: wallet FFI error %d\n", label_check.error);
        return false;
    }

    return label_check.is_available;
}

int64_t LEZCoreModule::add_label(const std::string& label, const std::string& account_id_hex, bool is_private) {
    const char* label_c = label.c_str();

    FfiBytes32 id{};
    if (!hexToBytes32(account_id_hex, &id)) {
        fprintf(stderr, "wallet_ffi_add_label: invalid account_id_hex");
        return FfiOperationError::FfiOperationError_InvalidAccountId;
    }

    FfiAccountIdWithPrivacy acc_id_with_privacy = {id, is_private};

    FfiOperationError error = wallet_ffi_add_label(walletHandle, label_c, acc_id_with_privacy);
    if (error != FfiOperationError_Success) {
        fprintf(stderr, "wallet_ffi_add_label failed : wallet FFI error %d\n", error);
    }

    return FfiOperationError_Success;
}

std::string LEZCoreModule::resolve_label(const std::string& label) {
    const char* label_c = label.c_str();

    AccountIdResolvedFromLabel acc_id_res = wallet_ffi_resolve_label(walletHandle, label_c);

    if (acc_id_res.error != FfiOperationError_Success) {
        fprintf(stderr, "wallet_ffi_resolve_label failed : wallet FFI error %d\n", acc_id_res.error);
        return {};
    }

    std::string hexed_account_id = bytes32ToHex(acc_id_res.account_id.account_id);

    if (acc_id_res.account_id.is_private) {
        return "Private/" + hexed_account_id;
    } else {
        return "Public/" + hexed_account_id;
    }
}

std::vector<std::string> LEZCoreModule::get_all_labels_for_account(const std::string& account_id_hex, bool is_private) {
    FfiAccountIdWithPrivacy acc_id_with_privacy;

    FfiBytes32 id{};
    if (!hexToBytes32(account_id_hex, &id)) {
        fprintf(stderr, "get_all_labels_for_account: invalid account_id_hex");
        return {};
    }

    acc_id_with_privacy.account_id = id;
    acc_id_with_privacy.is_private = is_private;

    LabelList label_list = wallet_ffi_get_all_labels_for_account(walletHandle, acc_id_with_privacy);

    if (label_list.error != FfiOperationError_Success) {
        fprintf(stderr, "wallet_ffi_get_all_labels_for_account failed : wallet FFI error %d\n", label_list.error);
        return {};
    }

    std::vector<std::string> result;
    result.reserve(label_list.labels_size);

    for (uintptr_t i = 0; i < label_list.labels_size; ++i) {
        result.emplace_back(label_list.labels_data[i]);
    }

    FfiOperationError err = wallet_ffi_free_label_list(&label_list);

    if (err != FfiOperationError_Success) {
        fprintf(stderr, "wallet_ffi_free_label_list failed : wallet FFI error %d\n", err);
        return {};
    }

    return result;
}

// === Sequencer queries ===
//
// Each method calls the matching sequencer_query_* FFI function on the handle we hold,
// marshals the returned C struct into compact JSON, then frees the FFI
// allocation with the matching primitives_free_ffi_* function. The frees take the outer
// pointer (PointerResult.value) and reclaim the whole allocation.

std::string LEZCoreModule::getAccount(const std::string& account_id) {
    adoptSequencerStart(0);
    if (!sequencerHandle) {
        fprintf(stderr, "getAccount failed : sequencer not started \n");
        return {};
    }

    FfiAccountId id;
    if (!accountStrToBytes32(account_id, &id)) {
        fprintf(stderr, "getAccount failed : invalid account id (need Base58 or 32-byte hex) \n");
        return {};
    }

    PointerResult_FfiOption_FfiAccount_____FfiOperationError res = sequencer_ffi_query_account(sequencerHandle, id);
    if (res.error != FfiOperationError_Success) {
        fprintf(stderr, "getAccount failed : sequencer FFI error %d\n", res.error);
        return {};
    }

    std::string out;

    if (res.value->is_some) {
        out = jsonToCompactString(ffiAccountToJson(*res.value->value));
    } else {
        fprintf(stderr, "getAccount warning : account with id %s not found \n", account_id.c_str());
    }

    // TODO: Yes, this is a typo, need to fix core_ffi.
    primitves_ffi_free_ffi_account_opt(res.value);
    return out;
}

std::string LEZCoreModule::getBlockById(const std::string& block_id) {
    adoptSequencerStart(0);
    if (!sequencerHandle) {
        fprintf(stderr, "getBlockById failed : sequencer not started \n");
        return {};
    }

    char* end = nullptr;
    const uint64_t id = std::strtoull(block_id.c_str(), &end, 10);
    if (end == block_id.c_str() || *end != '\0') {
        fprintf(stderr, "getBlockById failed : invalid block id \n");
        return {};
    }

    PointerResult_FfiBlockOpt__FfiOperationError res = sequencer_ffi_query_block(sequencerHandle, id);
    if (res.error != FfiOperationError_Success) {
        fprintf(stderr, "getBlockById failed : sequencer FFI error %d\n", res.error);
        return {};
    }

    std::string out;
    if (res.value->is_some) {
        out = jsonToCompactString(ffiBlockToJson(*res.value->value));
    } else {
        fprintf(stderr, "getBlockById warning : block with id %s not found \n", block_id.c_str());
    }

    primitives_ffi_free_ffi_block_opt(res.value);
    return out;
}

std::string LEZCoreModule::getBlockByHash(const std::string& hash) {
    adoptSequencerStart(0);
    if (!sequencerHandle) {
        fprintf(stderr, "getBlockByHash failed : sequencer not started \n");
        return {};
    }

    FfiHashType h;
    if (!hexToBytes32(hash, &h)) {
        fprintf(stderr, "getBlockByHash failed : invalid hash (need 32-byte hex) \n");
        return {};
    }

    PointerResult_FfiBlockOpt__FfiOperationError res = sequencer_ffi_query_block_by_hash(sequencerHandle, h);
    if (res.error != FfiOperationError_Success) {
        fprintf(stderr, "getBlockByHash failed : sequencer FFI error %d\n", res.error);
        return {};
    }

    std::string out;
    if (res.value->is_some) {
        out = jsonToCompactString(ffiBlockToJson(*res.value->value));
    } else {
        fprintf(stderr, "getBlockByHash warning : block with hash %s not found \n", hash.c_str());
    }
    primitives_ffi_free_ffi_block_opt(res.value);
    return out;
}

namespace {
    // A transaction's receipt lives in its block: finds the block and adds "block_id" and
    // "receipt" to `tx`, both null when the block cannot be found.
    void attachReceipt(const SequencerServiceFFI* sequencer, nlohmann::json& tx) {
        tx["block_id"] = nullptr;
        tx["receipt"] = nullptr;

        FfiHashType hash;
        if (!tx.contains("hash") || !hexToBytes32(tx["hash"].get<std::string>(), &hash)) {
            return;
        }
        const PointerResult_u64__FfiOperationError idRes = sequencer_ffi_query_block_by_tx_hash(sequencer, hash);
        if (idRes.error != FfiOperationError_Success || !idRes.value) {
            return;
        }
        const uint64_t blockId = *idRes.value;
        sequencer_ffi_free_query_block_id_by_transaction(idRes.value);

        const PointerResult_FfiBlockOpt__FfiOperationError blockRes = sequencer_ffi_query_block(sequencer, blockId);
        if (blockRes.error != FfiOperationError_Success) {
            return;
        }
        if (blockRes.value->is_some) {
            const nlohmann::json block = ffiBlockToJson(*blockRes.value->value);
            tx["block_id"] = block["block_id"];
            for (const auto& candidate : block["transactions"]) {
                if (candidate["hash"] == tx["hash"]) {
                    tx["receipt"] = candidate["receipt"];
                    break;
                }
            }
        }
        primitives_ffi_free_ffi_block_opt(blockRes.value);
    }
} // namespace

std::string LEZCoreModule::getTransaction(const std::string& hash) {
    adoptSequencerStart(0);
    if (!sequencerHandle) {
        fprintf(stderr, "getTransaction failed : sequencer not started \n");
        return {};
    }

    FfiHashType h;
    if (!hexToBytes32(hash, &h)) {
        fprintf(stderr, "getTransaction failed : invalid hash (need 32-byte hex) \n");
        return {};
    }

    PointerResult_FfiOption_FfiTransaction_____FfiOperationError res =
        sequencer_ffi_query_transaction(sequencerHandle, h);
    if (res.error != FfiOperationError_Success) {
        fprintf(stderr, "getTransaction failed : sequencer FFI error %d\n", res.error);
        return {};
    }

    std::string out;
    if (res.value->is_some) {
        nlohmann::json tx = ffiTransactionToJson(*res.value->value);
        attachReceipt(sequencerHandle, tx);
        out = jsonToCompactString(tx);
    } else {
        fprintf(stderr, "getTransaction warning : transaction with hash %s not found \n", hash.c_str());
    }
    primitives_ffi_free_ffi_transaction_opt(res.value);
    return out;
}

std::string LEZCoreModule::getBlocks(const std::string& before, const std::string& limit) {
    adoptSequencerStart(0);
    if (!sequencerHandle) {
        fprintf(stderr, "getBlocks failed : sequencer not started \n");
        return {};
    }

    char* end = nullptr;
    const uint64_t parsedLimit = std::strtoull(limit.c_str(), &end, 10);
    if (end == limit.c_str() || *end != '\0') {
        fprintf(stderr, "getBlocks failed : invalid limit \n");
        return {};
    }
    if (parsedLimit == 0) {
        // No need to call sequencer if limit is zero.
        return "[]";
    }
    const uint64_t limitNum = parsedLimit > 0 ? parsedLimit - 1 : 0;

    // `before` is the optional pagination cursor: an empty string means "from
    // the tip", a non-empty value that fails to parse is an error. `beforeVal`
    // must outlive the call since FfiOption_u64 borrows its address.
    uint64_t beforeVal = 0;
    bool hasBefore = false;
    if (!before.empty()) {
        char* bend = nullptr;
        beforeVal = std::strtoull(before.c_str(), &bend, 10);
        if (bend == before.c_str() || *bend != '\0') {
            fprintf(stderr, "getBlocks failed : invalid before \n");
            return {};
        }
        if (beforeVal == 0) {
            // Can not get blocks before zero block.
            return "[]";
        }
        --beforeVal;
        hasBefore = true;
    }    
    FfiOption_u64 beforeOpt;
    beforeOpt.is_some = hasBefore;
    beforeOpt.value = hasBefore ? &beforeVal : nullptr;

    PointerResult_FfiVec_FfiBlock_____FfiOperationError res =
        sequencer_ffi_query_block_vec(sequencerHandle, beforeOpt, limitNum);
    if (res.error != FfiOperationError_Success) {
        fprintf(stderr, "getBlocks failed : sequencer FFI error %d\n", res.error);
        return {};
    }

    nlohmann::json arr = nlohmann::json::array();
    for (uintptr_t i = res.value->len; i > 0; --i) {
        arr.push_back(ffiBlockToJson(res.value->entries[i - 1]));
    }
    primitives_ffi_free_ffi_block_vec(res.value);
    return jsonToCompactString(arr);
}

std::string LEZCoreModule::getLastFinalizedBlockId() {
    adoptSequencerStart(0);
    if (!sequencerHandle) {
        fprintf(stderr, "getLastFinalizedBlockId failed : sequencer not started \n");
        return {};
    }

    LastBlockIdResult res = sequencer_ffi_query_last_block(sequencerHandle);
    if ((res.error != FfiOperationError_Success) || !res.is_some) {
        fprintf(stderr, "getLastFinalizedBlockId failed : sequencer FFI error or no finalized block yet \n");
        return {};
    }

    // Bare decimal string; the id is returned inline, nothing to free.
    return u64ToString(res.block_id);
}

std::string LEZCoreModule::getStatus() {
    adoptSequencerStart(0);
    if (!sequencerHandle) {
        if (pendingStart) {
            return R"({"state":"Starting"})";
        }
        if (lastStartError != 0) {
            return R"({"state":"StartFailed","error_code":)" + std::to_string(lastStartError) + "}";
        }
        return {};
    }

    // Returned inline, nothing to free.
    const ExecutorStatusResult res = sequencer_ffi_query_executor_status(sequencerHandle);
    if (res.error != FfiOperationError_Success) {
        fprintf(stderr, "getStatus failed : sequencer FFI error %d\n", res.error);
        return {};
    }
    return jsonToCompactString(executorStatusToJson(res));
}

std::string LEZCoreModule::getTransactionsByAccount(
    const std::string& account_id,
    const std::string& offset,
    const std::string& limit
) {
    adoptSequencerStart(0);
    if (!sequencerHandle) {
        fprintf(stderr, "getTransactionsByAccount failed : sequencer not started \n");
        return {};
    }

    FfiAccountId id;
    if (!accountStrToBytes32(account_id, &id)) {
        fprintf(stderr, "getTransactionsByAccount failed : invalid account id (need Base58 or 32-byte hex) \n");
        return {};
    }

    char* offEnd = nullptr;
    char* limEnd = nullptr;
    const uint64_t offsetNum = std::strtoull(offset.c_str(), &offEnd, 10);
    const uint64_t limitNum = std::strtoull(limit.c_str(), &limEnd, 10);
    if (offEnd == offset.c_str() || *offEnd != '\0' || limEnd == limit.c_str() || *limEnd != '\0') {
        fprintf(stderr, "getTransactionsByAccount failed : invalid offset/limit \n");
        return {};
    }

    PointerResult_FfiVec_FfiTransaction_____FfiOperationError res =
        sequencer_ffi_query_transactions_by_account(sequencerHandle, id, offsetNum, limitNum);
    if (res.error != FfiOperationError_Success) {
        fprintf(stderr, "getTransactionsByAccount failed : sequencer FFI error %d\n", res.error);
        return {};
    }

    nlohmann::json arr = nlohmann::json::array();
    for (uintptr_t i = 0; i < res.value->len; ++i) {
        nlohmann::json tx = ffiTransactionToJson(res.value->entries[i]);
        attachReceipt(sequencerHandle, tx);
        arr.push_back(tx);
    }
    primitives_ffi_free_ffi_transaction_vec(res.value);
    return jsonToCompactString(arr);
}
