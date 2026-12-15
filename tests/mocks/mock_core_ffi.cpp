// Mock implementation of the core_ffi C functions.
// Replaces the real lssa core library at link time during unit tests.
// Return codes and out-parameter contents are controlled via LogosCMockStore.
//
// Conventions:
//  - Functions returning FfiOperationError use LOGOS_CMOCK_RETURN(int, "<fn>"); an
//    unset mock defaults to 0 (FfiOperationError_Success), so the happy path needs no setup.
//  - Out-parameters are filled with deterministic bytes only on success so tests
//    can assert on the resulting hex/JSON.

#include <logos_clib_mock.h>

extern "C" {
#include <core_ffi.h>
}

#include "mock_core_ffi_capture.h"

#include <chrono>
#include <thread>
#include <cstdlib>
#include <cstring>
#include <algorithm>
#include <vector>

namespace MockWalletFfiCapture {
std::vector<FfiAccountMention> lastMentions;
std::vector<std::vector<uint8_t>> lastViewingPublicKeys;
std::vector<FfiDependency> lastPrograms;
std::string lastSequencerHome;
std::string lastSequencerJson;
FeeSettings feeSettings;
std::atomic<bool> holdSequencerStart{false};
std::atomic<int> sequencerStartsFinished{0};
std::atomic<int> sequencerStops{0};
FeeSettings feeSettingsAtLastSend;
FfiTransactionReceiptLookup nextReceiptLookup{};
bool nextTransactionFound = false;
uint64_t nextTransactionBlockId = 0;
uint8_t lastLookupHash[32] = {};
int liveLookupTransactions = 0;
FfiChainHead nextChainHead{};
FfiBlockHeaderLookup nextHeaderLookup{};
std::atomic<bool> concurrentHeaderReplies{false};
std::atomic<bool> firstHeaderEntered{false};
std::atomic<bool> releaseFirstHeader{false};
std::atomic<int> concurrentHeaderCalls{0};
FfiBlockHeaderLookup firstHeaderReply{};
FfiBlockHeaderLookup secondHeaderReply{};
bool nextBlockFound = false;
MockBlockSpec nextBlock;
FfiChainProvenance nextProvenance{};
FfiTransactionInclusion nextInclusion{};
FfiChainViolation nextViolation = FfiChainViolation_None;
uint64_t lastChainBlockId = 0;
uint64_t lastChainDeadlineMs = 0;
int liveBlockLookups = 0;

void fillMockBlockLookup(FfiBlockLookup* out) {
    const MockBlockSpec& spec = nextBlock;
    auto* block = new FfiBlock{};
    block->header.block_id = spec.block_id;
    std::memset(block->header.hash.data, spec.hash_byte, 32);
    std::memset(block->header.prev_block_hash.data, 0x11, 32);
    block->header.timestamp = spec.timestamp;
    block->bedrock_status = spec.status;
    const size_t n = spec.roles.size();
    block->body.entries = n ? new FfiTransaction[n]{} : nullptr;
    block->body.len = n;
    block->body.capacity = n;
    for (size_t i = 0; i < n; ++i) {
        auto* body = new FfiPublicTransactionBody{};
        body->hash.data[0] = static_cast<uint8_t>(i);
        block->body.entries[i].kind = FfiTransactionKind_Public;
        block->body.entries[i].body.public_body = body;
        block->body.entries[i].body.private_body = nullptr;
    }
    const size_t r = spec.receipts.size();
    block->receipts.entries = r ? new FfiTransactionReceipt[r] : nullptr;
    block->receipts.len = r;
    block->receipts.capacity = r;
    std::copy(spec.receipts.begin(), spec.receipts.end(), block->receipts.entries);
    out->found = true;
    out->block = block;
    out->roles.entries = n ? new FfiTransactionRole[n] : nullptr;
    out->roles.len = n;
    out->roles.capacity = n;
    std::copy(spec.roles.begin(), spec.roles.end(), out->roles.entries);
    out->provenance = nextProvenance;
    ++liveBlockLookups;
}
} // namespace MockWalletFfiCapture

namespace {

// A single non-null sentinel handle handed back by create_new / open.
char g_fakeWallet = 0;
char g_fakeSequencer = 0;

// Backing storage for list_accounts (returned by pointer to the caller).
FfiAccountListEntry g_accountEntries[8];

// Fill a transfer result based on the mocked error code for `key`.
FfiOperationError fillTransferResult(const char* key, FfiTransferResult* out_result) {
    const int err = LogosCMockStore::instance().getReturn<int>(key);
    const MockWalletFfiCapture::FeeSettings& settings = MockWalletFfiCapture::feeSettings;
    MockWalletFfiCapture::feeSettingsAtLastSend = settings;
    if (out_result) {
        out_result->success = (err == 0);
        if (err == 0 && settings.dry_run) {
            out_result->tx_hash = nullptr;
            out_result->is_dry_run = true;
            out_result->dry_run.fee_at_head.data[0] = 42;
            out_result->fee.kind = FfiFeeKind_Public;
            out_result->fee.public_fee.gas_limit = settings.fee_params.gas_limit;
        } else if (err == 0) {
            const char* tx = LogosCMockStore::instance().getReturnString("transfer_tx_hash");
            // getReturnString yields "" (non-null) when unset; fall back to a default.
            out_result->tx_hash = strdup((tx && *tx) ? tx : "0xmocktxhash");
        } else {
            out_result->tx_hash = nullptr;
        }
    }
    return static_cast<FfiOperationError>(err);
}

} // namespace

extern "C" {

// === Lifecycle ===

FfiCreateWalletOutput wallet_ffi_create_new(const char*, const char*, const char*, const SequencerServiceFFI*) {
    LOGOS_CMOCK_RECORD("wallet_ffi_create_new");
    const int ok = LOGOS_CMOCK_RETURN(int, "wallet_ffi_create_new");
    const char* mnemonic_ok = LOGOS_CMOCK_RETURN_STRING("wallet_ffi_create_new");
    FfiCreateWalletOutput output;
    char* mn_char = strdup((mnemonic_ok && *mnemonic_ok) ? mnemonic_ok : "word word");
    output.mnemonic = mn_char;
    output.wallet = ok ? reinterpret_cast<WalletHandle*>(&g_fakeWallet) : nullptr;
    return output;
}

FfiOperationError wallet_ffi_open(const char*, const char*, const SequencerServiceFFI*, const char*, WalletHandle** out_handle) {
    LOGOS_CMOCK_RECORD("wallet_ffi_open");
    const int rc = LOGOS_CMOCK_RETURN(int, "wallet_ffi_open");
    const auto err = static_cast<FfiOperationError>(rc);
    if (err == FfiOperationError_Success && out_handle) {
        *out_handle = reinterpret_cast<WalletHandle*>(&g_fakeWallet);
    }
    return err;
}

FfiOperationError wallet_ffi_save(WalletHandle*) {
    LOGOS_CMOCK_RECORD("wallet_ffi_save");
    return static_cast<FfiOperationError>(LOGOS_CMOCK_RETURN(int, "wallet_ffi_save"));
}

void wallet_ffi_destroy(WalletHandle*) {
    LOGOS_CMOCK_RECORD("wallet_ffi_destroy");
}

FfiOperationError wallet_ffi_restore_data(WalletHandle*, const char*, uint32_t) {
    LOGOS_CMOCK_RECORD("wallet_ffi_restore_data");
    const int err = LOGOS_CMOCK_RETURN(int, "wallet_ffi_restore_data");
    return static_cast<FfiOperationError>(err);
}

static std::string copyOrEmpty(const char* s) {
    return s ? std::string(s) : std::string();
}

FfiOperationError sequencer_ffi_setup(const char *home,
                                      const char *args_json,
                                      FfiBytes32 *out_channel_public_key) {
    LOGOS_CMOCK_RECORD("sequencer_ffi_setup");
    MockWalletFfiCapture::lastSequencerHome = copyOrEmpty(home);
    MockWalletFfiCapture::lastSequencerJson = copyOrEmpty(args_json);
    const int err = LOGOS_CMOCK_RETURN(int, "sequencer_ffi_setup");
    if (err == 0 && out_channel_public_key) {
        memset(out_channel_public_key->data, 0xC5, sizeof(out_channel_public_key->data));
    }
    return static_cast<FfiOperationError>(err);
}

bool sequencer_ffi_is_healthy(const SequencerServiceFFI *sequencer) {
    LOGOS_CMOCK_RECORD("sequencer_ffi_is_healthy");
    return LOGOS_CMOCK_RETURN(int, "sequencer_ffi_is_healthy") != 0;
}

InitializedSequencerServiceFFIResult sequencer_ffi_start_sequencer(const Runtime *runtime,
                                                                   const char *home,
                                                                   const char *overrides_json) {
    LOGOS_CMOCK_RECORD("sequencer_ffi_start_sequencer");
    MockWalletFfiCapture::lastSequencerHome = copyOrEmpty(home);
    MockWalletFfiCapture::lastSequencerJson = copyOrEmpty(overrides_json);
    const int ok = LOGOS_CMOCK_RETURN(int, "sequencer_ffi_start_sequencer");
    InitializedSequencerServiceFFIResult res;
    res.error = static_cast<FfiOperationError>(ok);
    res.value = ok ? reinterpret_cast<SequencerServiceFFI*>(&g_fakeSequencer) : nullptr;
    while (MockWalletFfiCapture::holdSequencerStart) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    ++MockWalletFfiCapture::sequencerStartsFinished;
    return res;
}

FfiOperationError sequencer_ffi_stop_sequencer(SequencerServiceFFI *sequencer) {
    LOGOS_CMOCK_RECORD("sequencer_ffi_stop_sequencer");
    const int err = LOGOS_CMOCK_RETURN(int, "sequencer_ffi_stop_sequencer");
    // Counted last: an abandoned start calls this from its own thread, and a test waiting on the
    // counter must not touch the (unsynchronised) mock store before this call is done with it.
    ++MockWalletFfiCapture::sequencerStops;
    return static_cast<FfiOperationError>(err);
}

void sequencer_ffi_init_logger(const char *level) {
    LOGOS_CMOCK_RECORD("sequencer_ffi_init_logger");
}

// === Account management ===

FfiOperationError wallet_ffi_create_account_public(WalletHandle*, FfiBytes32* out_id) {
    LOGOS_CMOCK_RECORD("wallet_ffi_create_account_public");
    const int err = LOGOS_CMOCK_RETURN(int, "wallet_ffi_create_account_public");
    if (err == 0 && out_id) {
        memset(out_id->data, 0xAB, sizeof(out_id->data));
    }
    return static_cast<FfiOperationError>(err);
}

FfiOperationError wallet_ffi_create_account_private(WalletHandle*, FfiBytes32* out_id) {
    LOGOS_CMOCK_RECORD("wallet_ffi_create_account_private");
    const int err = LOGOS_CMOCK_RETURN(int, "wallet_ffi_create_account_private");
    if (err == 0 && out_id) {
        memset(out_id->data, 0xCD, sizeof(out_id->data));
    }
    return static_cast<FfiOperationError>(err);
}

FfiOperationError wallet_ffi_list_accounts(WalletHandle*, FfiAccountList* out_list) {
    LOGOS_CMOCK_RECORD("wallet_ffi_list_accounts");
    const int err = LOGOS_CMOCK_RETURN(int, "wallet_ffi_list_accounts");
    if (!out_list) {
        return static_cast<FfiOperationError>(err);
    }
    if (err == 0) {
        int count = LOGOS_CMOCK_RETURN(int, "list_accounts_count");
        if (count < 0) count = 0;
        if (count > 8) count = 8;
        for (int i = 0; i < count; ++i) {
            memset(g_accountEntries[i].account_id.data, 0x10 + i, sizeof(g_accountEntries[i].account_id.data));
            g_accountEntries[i].is_public = (i % 2 == 0);
        }
        out_list->entries = g_accountEntries;
        out_list->count = static_cast<uintptr_t>(count);
    } else {
        out_list->entries = nullptr;
        out_list->count = 0;
    }
    return static_cast<FfiOperationError>(err);
}

void wallet_ffi_free_account_list(FfiAccountList* list) {
    LOGOS_CMOCK_RECORD("wallet_ffi_free_account_list");
    if (list) {
        list->entries = nullptr;
        list->count = 0;
    }
}

void primitives_ffi_free_private_account_keys(FfiPrivateAccountKeys *keys) {
    LOGOS_CMOCK_RECORD("primitives_ffi_free_private_account_keys");
}

FfiOperationError wallet_ffi_make_private_account_keys_from_raw(FfiBytes32 nullifier_public_key,
                                                                     const uint8_t *viewing_public_key,
                                                                     uintptr_t viewing_public_key_len,
                                                                     FfiPrivateAccountKeys *out_keys) {
    LOGOS_CMOCK_RECORD("wallet_ffi_make_private_account_keys_from_raw");
    const int err = LOGOS_CMOCK_RETURN(int, "wallet_ffi_make_private_account_keys_from_raw");
    if (!out_keys) {
        return static_cast<FfiOperationError>(err);
    }
    if (err == 0) {
        int count = LOGOS_CMOCK_RETURN(int, "wallet_ffi_make_private_account_keys_from_raw");
        FfiBytes32 npk{};
        for (size_t i = 0; i < sizeof(npk.data); ++i) {
            npk.data[i] = static_cast<uint8_t>(i + 1);
        }
            
        auto* data = static_cast<uint8_t*>(std::malloc(1184));
        for (size_t i = 0; i < 1184; ++i) {
            data[i] = static_cast<uint8_t>((i * 7 + 3) & 0xFF);
        }

        out_keys->nullifier_public_key = npk;
        out_keys->viewing_public_key.entries  = data;
        out_keys->viewing_public_key.len      = 1184;
        out_keys->viewing_public_key.capacity = 1184;
    } else {
        FfiBytes32 nullifier_public_key = {};
        out_keys->nullifier_public_key = nullifier_public_key;
        out_keys->viewing_public_key.entries = nullptr;
        out_keys->viewing_public_key.len = 0;
        out_keys->viewing_public_key.capacity = 0;
    }
    return static_cast<FfiOperationError>(err);
}

// === Account queries ===

FfiOperationError wallet_ffi_get_balance(WalletHandle*, const FfiBytes32*, bool, uint8_t (*out_balance)[16]) {
    LOGOS_CMOCK_RECORD("wallet_ffi_get_balance");
    const int err = LOGOS_CMOCK_RETURN(int, "wallet_ffi_get_balance");
    if (err == 0 && out_balance) {
        const uint64_t value = static_cast<uint64_t>(LOGOS_CMOCK_RETURN(int, "get_balance_value"));
        memset(*out_balance, 0, 16);
        for (int i = 0; i < 8; ++i) {
            (*out_balance)[i] = static_cast<uint8_t>((value >> (i * 8)) & 0xFF);
        }
    }
    return static_cast<FfiOperationError>(err);
}

static FfiOperationError fillProgram(const char* key, FfiProgram *ffi_program) {
    const int err = LogosCMockStore::instance().getReturn<int>(key);
    if (err == 0 && ffi_program) {
        memset(const_cast<uint8_t*>(ffi_program->elf_data), 0xAA, 100);
        ffi_program->elf_size = 100;
    }
    return static_cast<FfiOperationError>(err);
}

// One actor_state owned by program 0xAA..AA holding the bytes {0x07, 0x08}.
static FfiOperationError fillAccount(const char* key, FfiAccount* out_account) {
    const int err = LogosCMockStore::instance().getReturn<int>(key);
    if (err == 0 && out_account) {
        auto* actor_state = static_cast<FfiActorState*>(calloc(1, sizeof(FfiActorState)));
        memset(actor_state->program.data, 0xAA, sizeof(actor_state->program.data));
        auto* data = static_cast<uint8_t*>(malloc(2));
        data[0] = 0x07;
        data[1] = 0x08;
        actor_state->data = data;
        actor_state->data_len = 2;
        out_account->actor_states = actor_state;
        out_account->actor_states_len = 1;
        memset(out_account->nonce.data, 0, sizeof(out_account->nonce.data));
        out_account->nonce.data[0] = 0x01;
    }
    return static_cast<FfiOperationError>(err);
}

static FfiOperationError fillPublicAccountIdentity(const char* key, FfiAccountIdentity *out_account_identity) {
    const int err = LogosCMockStore::instance().getReturn<int>(key);
    if (err == 0 && out_account_identity) {
        out_account_identity->kind = FfiAccountIdentityKind::FfiAccountIdentityKind_Public;
        memset(out_account_identity->account_id.data, 0xAA, sizeof(out_account_identity->account_id));
        out_account_identity->key_path = nullptr;
        memset(out_account_identity->nullifier_secret_key.data, 0x00, sizeof(out_account_identity->nullifier_secret_key));
        memset(out_account_identity->nullifier_public_key.data, 0x00, sizeof(out_account_identity->nullifier_public_key));
        out_account_identity->viewing_public_key = nullptr;
        out_account_identity->viewing_public_key_len = 0;
    }
    return static_cast<FfiOperationError>(err);
}

static FfiOperationError fillPrivateAccountIdentity(const char* key, FfiAccountIdentity *out_account_identity) {
    const int err = LogosCMockStore::instance().getReturn<int>(key);
    if (err == 0 && out_account_identity) {
        out_account_identity->kind = FfiAccountIdentityKind::FfiAccountIdentityKind_PrivateOwned;
        memset(out_account_identity->account_id.data, 0xAB, sizeof(out_account_identity->account_id));
        out_account_identity->key_path = nullptr;
        memset(out_account_identity->nullifier_secret_key.data, 0x11, sizeof(out_account_identity->nullifier_secret_key));
        memset(out_account_identity->nullifier_public_key.data, 0x22, sizeof(out_account_identity->nullifier_public_key));
        out_account_identity->viewing_public_key = nullptr;
        out_account_identity->viewing_public_key_len = 0;
    }
    return static_cast<FfiOperationError>(err);
}

static FfiOperationError fillTransactionResult(const char* key, FfiTransactionResult *out_result) {
    const int err = LogosCMockStore::instance().getReturn<int>(key);
    if (out_result) {
        out_result->success = (err == 0);
        if (err == 0) {
            const char* tx = LogosCMockStore::instance().getReturnString("transaction_tx_hash");
            // getReturnString yields "" (non-null) when unset; fall back to a default.
            out_result->tx_hash = strdup((tx && *tx) ? tx : "0xmocktxhash2");
        } else {
            out_result->tx_hash = nullptr;
        }
        out_result->secrets_data = nullptr;
        out_result->secrets_size = 0; 
    }
    return static_cast<FfiOperationError>(err);
}

FfiOperationError wallet_ffi_get_account_public(WalletHandle*, const FfiBytes32*, FfiAccount* out_account) {
    LOGOS_CMOCK_RECORD("wallet_ffi_get_account_public");
    return fillAccount("wallet_ffi_get_account_public", out_account);
}

FfiOperationError wallet_ffi_get_account_private(WalletHandle*, const FfiBytes32*, FfiAccount* out_account) {
    LOGOS_CMOCK_RECORD("wallet_ffi_get_account_private");
    return fillAccount("wallet_ffi_get_account_private", out_account);
}

void wallet_ffi_free_account_data(FfiAccount* account) {
    LOGOS_CMOCK_RECORD("wallet_ffi_free_account_data");
    if (account && account->actor_states) {
        for (uintptr_t i = 0; i < account->actor_states_len; ++i)
            free(const_cast<uint8_t*>(account->actor_states[i].data));
        free(const_cast<FfiActorState*>(account->actor_states));
        account->actor_states = nullptr;
        account->actor_states_len = 0;
    }
}

FfiOperationError wallet_ffi_get_public_account_initial_key(WalletHandle*, const FfiBytes32*, FfiSigningKeyState* out_initial_key) {
    LOGOS_CMOCK_RECORD("wallet_ffi_get_public_account_initial_key");
    const int err = LOGOS_CMOCK_RETURN(int, "wallet_ffi_get_public_account_initial_key");
    if (err == 0 && out_initial_key) {
        out_initial_key->key_type = FfiKeyType_Schnorr;
        memset(out_initial_key->key_commitment.data, 0xBE, sizeof(out_initial_key->key_commitment.data));
    }
    return static_cast<FfiOperationError>(err);
}

FfiOperationError wallet_ffi_get_private_account_keys(WalletHandle*, const FfiBytes32*, FfiPrivateAccountKeys* out_keys) {
    LOGOS_CMOCK_RECORD("wallet_ffi_get_private_account_keys");
    const int err = LOGOS_CMOCK_RETURN(int, "wallet_ffi_get_private_account_keys");
    if (err == 0 && out_keys) {
        memset(out_keys->nullifier_public_key.data, 0xEF, sizeof(out_keys->nullifier_public_key.data));
        out_keys->viewing_public_key.entries = nullptr;
        out_keys->viewing_public_key.len = 0;
        out_keys->viewing_public_key.capacity = 0;
    }
    return static_cast<FfiOperationError>(err);
}

void wallet_ffi_free_private_account_keys(FfiPrivateAccountKeys* keys) {
    LOGOS_CMOCK_RECORD("wallet_ffi_free_private_account_keys");
    if (keys && keys->viewing_public_key.entries) {
        free(const_cast<uint8_t*>(keys->viewing_public_key.entries));
        keys->viewing_public_key.entries = nullptr;
        keys->viewing_public_key.len = 0;
        keys->viewing_public_key.capacity = 0;
    }
}

// === Account encoding ===

char* wallet_ffi_account_id_to_base58(const FfiBytes32*) {
    LOGOS_CMOCK_RECORD("wallet_ffi_account_id_to_base58");
    const char* str = LOGOS_CMOCK_RETURN_STRING("wallet_ffi_account_id_to_base58");
    return strdup((str && *str) ? str : "MockBase58Address");
}

FfiOperationError wallet_ffi_account_id_from_base58(const char*, FfiBytes32* out_id) {
    LOGOS_CMOCK_RECORD("wallet_ffi_account_id_from_base58");
    const int err = LOGOS_CMOCK_RETURN(int, "wallet_ffi_account_id_from_base58");
    if (err == 0 && out_id) {
        memset(out_id->data, 0x5A, sizeof(out_id->data));
    }
    return static_cast<FfiOperationError>(err);
}

void primitives_ffi_free_cstring(char* s) {
    LOGOS_CMOCK_RECORD("primitives_ffi_free_cstring");
    if (s) {
        free(s);
    }
}

// === Blockchain synchronisation ===

FfiOperationError wallet_ffi_sync_to_block(WalletHandle*, uint64_t) {
    LOGOS_CMOCK_RECORD("wallet_ffi_sync_to_block");
    return static_cast<FfiOperationError>(LOGOS_CMOCK_RETURN(int, "wallet_ffi_sync_to_block"));
}

FfiOperationError wallet_ffi_get_last_synced_block(WalletHandle*, uint64_t* out_block_id) {
    LOGOS_CMOCK_RECORD("wallet_ffi_get_last_synced_block");
    const int err = LOGOS_CMOCK_RETURN(int, "wallet_ffi_get_last_synced_block");
    if (err == 0 && out_block_id) {
        *out_block_id = static_cast<uint64_t>(LOGOS_CMOCK_RETURN(int, "last_synced_block_value"));
    }
    return static_cast<FfiOperationError>(err);
}

FfiOperationError wallet_ffi_get_current_block_height(WalletHandle*, uint64_t* out_block_height) {
    LOGOS_CMOCK_RECORD("wallet_ffi_get_current_block_height");
    const int err = LOGOS_CMOCK_RETURN(int, "wallet_ffi_get_current_block_height");
    if (err == 0 && out_block_height) {
        *out_block_height = static_cast<uint64_t>(LOGOS_CMOCK_RETURN(int, "current_block_height_value"));
    }
    return static_cast<FfiOperationError>(err);
}

// === Transfers / registration ===

// === Fees ===

FfiOperationError wallet_ffi_set_dry_run(WalletHandle*, bool dry_run) {
    LOGOS_CMOCK_RECORD("wallet_ffi_set_dry_run");
    const int err = LOGOS_CMOCK_RETURN(int, "wallet_ffi_set_dry_run");
    if (err == 0) MockWalletFfiCapture::feeSettings.dry_run = dry_run;
    return static_cast<FfiOperationError>(err);
}

FfiOperationError wallet_ffi_set_fee_params(WalletHandle*, const FfiFeeParams* params) {
    LOGOS_CMOCK_RECORD("wallet_ffi_set_fee_params");
    const int err = LOGOS_CMOCK_RETURN(int, "wallet_ffi_set_fee_params");
    if (err == 0) {
        MockWalletFfiCapture::feeSettings.has_fee_params = params != nullptr;
        MockWalletFfiCapture::feeSettings.fee_params = params ? *params : FfiFeeParams{};
    }
    return static_cast<FfiOperationError>(err);
}

FfiOperationError wallet_ffi_set_allow_revert(WalletHandle*, bool allow_revert) {
    LOGOS_CMOCK_RECORD("wallet_ffi_set_allow_revert");
    const int err = LOGOS_CMOCK_RETURN(int, "wallet_ffi_set_allow_revert");
    if (err == 0) MockWalletFfiCapture::feeSettings.allow_revert = allow_revert;
    return static_cast<FfiOperationError>(err);
}

FfiOperationError wallet_ffi_get_fee_state(WalletHandle*, FfiFeeState* out_fee_state) {
    LOGOS_CMOCK_RECORD("wallet_ffi_get_fee_state");
    const int err = LOGOS_CMOCK_RETURN(int, "wallet_ffi_get_fee_state");
    if (err == 0 && out_fee_state) {
        *out_fee_state = FfiFeeState{};
        out_fee_state->height = 10;
        out_fee_state->base_fee_exec = 3;
    }
    return static_cast<FfiOperationError>(err);
}

FfiOperationError wallet_ffi_transfer_public(
    WalletHandle*, const FfiBytes32*, const FfiBytes32*, const uint8_t (*)[16], FfiTransferResult* out_result) {
    LOGOS_CMOCK_RECORD("wallet_ffi_transfer_public");
    return fillTransferResult("wallet_ffi_transfer_public", out_result);
}

FfiOperationError wallet_ffi_transfer_shielded(
    WalletHandle*, const FfiBytes32*, const FfiPrivateAccountKeys*,
    const uint8_t (*)[16],
    const char*,
    FfiTransferResult* out_result) {
    LOGOS_CMOCK_RECORD("wallet_ffi_transfer_shielded");
    return fillTransferResult("wallet_ffi_transfer_shielded", out_result);
}

FfiOperationError wallet_ffi_transfer_deshielded(
    WalletHandle*, const FfiBytes32*, const FfiBytes32*, const uint8_t (*)[16], FfiTransferResult* out_result) {
    LOGOS_CMOCK_RECORD("wallet_ffi_transfer_deshielded");
    return fillTransferResult("wallet_ffi_transfer_deshielded", out_result);
}

FfiOperationError wallet_ffi_transfer_private(
    WalletHandle*, const FfiBytes32*, const FfiPrivateAccountKeys*,
    const uint8_t (*)[16], FfiTransferResult* out_result) {
    LOGOS_CMOCK_RECORD("wallet_ffi_transfer_private");
    return fillTransferResult("wallet_ffi_transfer_private", out_result);
}

FfiOperationError wallet_ffi_transfer_shielded_owned(
    WalletHandle*, const FfiBytes32*, const FfiBytes32*, const uint8_t (*)[16],
    const char *,
    FfiTransferResult* out_result) {
    LOGOS_CMOCK_RECORD("wallet_ffi_transfer_shielded_owned");
    return fillTransferResult("wallet_ffi_transfer_shielded_owned", out_result);
}

FfiOperationError wallet_ffi_transfer_private_owned(
    WalletHandle*, const FfiBytes32*, const FfiBytes32*, const uint8_t (*)[16], FfiTransferResult* out_result) {
    LOGOS_CMOCK_RECORD("wallet_ffi_transfer_private_owned");
    return fillTransferResult("wallet_ffi_transfer_private_owned", out_result);
}

void wallet_ffi_free_transfer_result(FfiTransferResult* result) {
    LOGOS_CMOCK_RECORD("wallet_ffi_free_transfer_result");
    if (result && result->tx_hash) {
        free(result->tx_hash);
        result->tx_hash = nullptr;
    }
}

FfiOperationError wallet_ffi_resolve_public_account(FfiBytes32 account_id, bool needs_sign, FfiAccountIdentity *out_account_identity) {
    LOGOS_CMOCK_RECORD("wallet_ffi_resolve_public_account");
    const FfiOperationError err = fillPublicAccountIdentity("wallet_ffi_resolve_public_account", out_account_identity);
    // As the real resolver does: an account that need not sign is mentioned as PublicNoSign.
    if (err == FfiOperationError_Success && out_account_identity && !needs_sign)
        out_account_identity->kind = FfiAccountIdentityKind::FfiAccountIdentityKind_PublicNoSign;
    return err;
}

FfiOperationError wallet_ffi_resolve_private_account(WalletHandle *handle, FfiBytes32 account_id, FfiAccountIdentity *out_account_identity){
    LOGOS_CMOCK_RECORD("wallet_ffi_resolve_private_account");
    return fillPrivateAccountIdentity("wallet_ffi_resolve_private_account", out_account_identity);
}

void wallet_ffi_free_account_identity(FfiAccountIdentity *account_identity){
    LOGOS_CMOCK_RECORD("wallet_ffi_free_account_identity");
    if (account_identity && account_identity->viewing_public_key) {
        free(const_cast<uint8_t*>(account_identity->viewing_public_key));
        account_identity->viewing_public_key = nullptr;
        account_identity->viewing_public_key_len = 0;
    }
}

void wallet_ffi_free_transaction_result(FfiTransactionResult *result) {
    LOGOS_CMOCK_RECORD("wallet_ffi_free_transaction_result");
    if (result && result->tx_hash) {
        free(const_cast<char*>(result->tx_hash));
        result->tx_hash = nullptr;
    }
} 

void wallet_ffi_free_ffi_program(FfiProgram *ffi_program) {
    LOGOS_CMOCK_RECORD("wallet_ffi_free_ffi_program");
    if (ffi_program && ffi_program->elf_data) {
        free(const_cast<uint8_t*>(ffi_program->elf_data));
        ffi_program->elf_data = nullptr;
        ffi_program->elf_size = 0;
    }
}

FfiOperationError wallet_ffi_send_generic_public_transaction(WalletHandle *handle, const FfiAccountMention *account_mentions,
uintptr_t account_mentions_size, uintptr_t root_mention, const uint8_t *message, uintptr_t message_size,
const FfiBytes32 *payer, FfiTransactionResult *out_result) {
    LOGOS_CMOCK_RECORD("wallet_ffi_send_generic_public_transaction");
    MockWalletFfiCapture::lastMentions.assign(account_mentions, account_mentions + account_mentions_size);
    return fillTransactionResult("wallet_ffi_send_generic_public_transaction", out_result);
}

FfiOperationError wallet_ffi_send_generic_private_transaction(WalletHandle *handle, const FfiAccountMention *account_mentions,
uintptr_t account_mentions_size, uintptr_t root_mention, const uint8_t *message, uintptr_t message_size,
const FfiProgramCatalog *programs, FfiTransactionResult *out_result){
    LOGOS_CMOCK_RECORD("wallet_ffi_send_generic_private_transaction");
    MockWalletFfiCapture::lastMentions.assign(account_mentions, account_mentions + account_mentions_size);
    MockWalletFfiCapture::lastViewingPublicKeys.clear();
    for (uintptr_t i = 0; i < account_mentions_size; ++i) {
        const FfiAccountIdentity& identity = account_mentions[i].identity;
        MockWalletFfiCapture::lastViewingPublicKeys.emplace_back(
            identity.viewing_public_key, identity.viewing_public_key + identity.viewing_public_key_len);
    }
    MockWalletFfiCapture::lastPrograms.assign(
        programs->programs, programs->programs + programs->programs_size);
    return fillTransactionResult("wallet_ffi_send_generic_private_transaction", out_result);
}    

FfiOperationError wallet_ffi_program_loader_deploy(WalletHandle*, const FfiBytes32*, const FfiBytes32*, uintptr_t,
                                                const uint8_t*, uintptr_t, bool, const FfiBytes32*,
                                                FfiTransactionResult* out_result) {
    LOGOS_CMOCK_RECORD("wallet_ffi_program_loader_deploy");
    return fillTransactionResult("wallet_ffi_program_loader_deploy", out_result);
}

FfiOperationError wallet_ffi_poll_transaction_status(WalletHandle *handle, FfiBytes32 tx_hash, bool *transaction_status) {
    LOGOS_CMOCK_RECORD("wallet_ffi_poll_transaction_status");
    const int err = LogosCMockStore::instance().getReturn<int>("wallet_ffi_poll_transaction_status");
    *transaction_status = (err == 0);
    return static_cast<FfiOperationError>(err);
}

// Mirrors core_ffi: the output is reset first, and filled only on success.
FfiOperationError wallet_ffi_get_transaction_receipt(WalletHandle*, FfiBytes32 tx_hash, FfiTransactionReceiptLookup* out_lookup) {
    LOGOS_CMOCK_RECORD("wallet_ffi_get_transaction_receipt");
    if (!out_lookup) {
        return FfiOperationError_NullPointer;
    }
    std::memcpy(MockWalletFfiCapture::lastLookupHash, tx_hash.data, 32);
    *out_lookup = FfiTransactionReceiptLookup{};
    out_lookup->status = FfiReceiptStatus_Unknown;
    const int err = LogosCMockStore::instance().getReturn<int>("wallet_ffi_get_transaction_receipt");
    if (err == 0) {
        *out_lookup = MockWalletFfiCapture::nextReceiptLookup;
    }
    return static_cast<FfiOperationError>(err);
}

FfiOperationError wallet_ffi_get_transaction(WalletHandle*, FfiBytes32 tx_hash, FfiTransactionLookup* out_lookup) {
    LOGOS_CMOCK_RECORD("wallet_ffi_get_transaction");
    if (!out_lookup) {
        return FfiOperationError_NullPointer;
    }
    std::memcpy(MockWalletFfiCapture::lastLookupHash, tx_hash.data, 32);
    *out_lookup = FfiTransactionLookup{false, 0, nullptr};
    const int err = LogosCMockStore::instance().getReturn<int>("wallet_ffi_get_transaction");
    if (err == 0 && MockWalletFfiCapture::nextTransactionFound) {
        auto* body = new FfiPublicTransactionBody{};
        body->hash = tx_hash;
        auto* tx = new FfiTransaction{};
        tx->kind = FfiTransactionKind_Public;
        tx->body.public_body = body;
        tx->body.private_body = nullptr;
        out_lookup->found = true;
        out_lookup->block_id = MockWalletFfiCapture::nextTransactionBlockId;
        out_lookup->transaction = tx;
        ++MockWalletFfiCapture::liveLookupTransactions;
    }
    return static_cast<FfiOperationError>(err);
}

void wallet_ffi_free_transaction_lookup(FfiTransactionLookup* lookup) {
    LOGOS_CMOCK_RECORD("wallet_ffi_free_transaction_lookup");
    if (!lookup) {
        return;
    }
    if (lookup->transaction) {
        delete lookup->transaction->body.public_body;
        delete lookup->transaction;
        --MockWalletFfiCapture::liveLookupTransactions;
    }
    *lookup = FfiTransactionLookup{false, 0, nullptr};
}

// T32-U2 chain lookups. Each mirrors core_ffi: the output is reset first, filled on success, and
// carries the violation on an InconsistentResponse.

FfiOperationError wallet_ffi_get_chain_head(WalletHandle*, uint64_t deadline_ms, FfiChainHead* out_head) {
    LOGOS_CMOCK_RECORD("wallet_ffi_get_chain_head");
    if (!out_head) {
        return FfiOperationError_NullPointer;
    }
    MockWalletFfiCapture::lastChainDeadlineMs = deadline_ms;
    *out_head = FfiChainHead{};
    out_head->status = FfiChainHeadStatus_Empty;
    const int err = LogosCMockStore::instance().getReturn<int>("wallet_ffi_get_chain_head");
    if (err == 0) {
        *out_head = MockWalletFfiCapture::nextChainHead;
    } else if (err == FfiOperationError_InconsistentResponse) {
        out_head->violation = MockWalletFfiCapture::nextViolation;
    }
    return static_cast<FfiOperationError>(err);
}

FfiOperationError wallet_ffi_get_block_header(WalletHandle*, uint64_t block_id, uint64_t deadline_ms, FfiBlockHeaderLookup* out_lookup) {
    if (MockWalletFfiCapture::concurrentHeaderReplies.load()) {
        if (!out_lookup) {
            return FfiOperationError_NullPointer;
        }
        const int call = MockWalletFfiCapture::concurrentHeaderCalls.fetch_add(1);
        if (call == 0) {
            MockWalletFfiCapture::firstHeaderEntered.store(true);
            while (!MockWalletFfiCapture::releaseFirstHeader.load()) {
                std::this_thread::yield();
            }
            *out_lookup = MockWalletFfiCapture::firstHeaderReply;
        } else {
            *out_lookup = MockWalletFfiCapture::secondHeaderReply;
        }
        return FfiOperationError_Success;
    }
    LOGOS_CMOCK_RECORD("wallet_ffi_get_block_header");
    if (!out_lookup) {
        return FfiOperationError_NullPointer;
    }
    MockWalletFfiCapture::lastChainBlockId = block_id;
    MockWalletFfiCapture::lastChainDeadlineMs = deadline_ms;
    *out_lookup = FfiBlockHeaderLookup{};
    const int err = LogosCMockStore::instance().getReturn<int>("wallet_ffi_get_block_header");
    if (err == 0) {
        *out_lookup = MockWalletFfiCapture::nextHeaderLookup;
    } else if (err == FfiOperationError_InconsistentResponse) {
        out_lookup->violation = MockWalletFfiCapture::nextViolation;
    }
    return static_cast<FfiOperationError>(err);
}

FfiOperationError wallet_ffi_get_block(WalletHandle*, uint64_t block_id, uint64_t deadline_ms, FfiBlockLookup* out_lookup) {
    LOGOS_CMOCK_RECORD("wallet_ffi_get_block");
    if (!out_lookup) {
        return FfiOperationError_NullPointer;
    }
    MockWalletFfiCapture::lastChainBlockId = block_id;
    MockWalletFfiCapture::lastChainDeadlineMs = deadline_ms;
    *out_lookup = FfiBlockLookup{};
    const int err = LogosCMockStore::instance().getReturn<int>("wallet_ffi_get_block");
    if (err == 0) {
        out_lookup->provenance = MockWalletFfiCapture::nextProvenance;
        if (MockWalletFfiCapture::nextBlockFound) {
            MockWalletFfiCapture::fillMockBlockLookup(out_lookup);
        }
    } else if (err == FfiOperationError_InconsistentResponse) {
        out_lookup->violation = MockWalletFfiCapture::nextViolation;
    }
    return static_cast<FfiOperationError>(err);
}

void wallet_ffi_free_block_lookup(FfiBlockLookup* lookup) {
    LOGOS_CMOCK_RECORD("wallet_ffi_free_block_lookup");
    if (!lookup) {
        return;
    }
    if (lookup->block) {
        FfiBlock* block = lookup->block;
        for (uintptr_t i = 0; i < block->body.len; ++i) {
            delete block->body.entries[i].body.public_body;
        }
        delete[] block->body.entries;
        delete[] block->receipts.entries;
        delete block;
        --MockWalletFfiCapture::liveBlockLookups;
    }
    delete[] lookup->roles.entries;
    lookup->found = false;
    lookup->block = nullptr;
    lookup->roles = FfiVec_FfiTransactionRole{};
}

FfiOperationError wallet_ffi_get_transaction_inclusion(WalletHandle*, FfiBytes32 tx_hash, uint64_t deadline_ms, FfiTransactionInclusion* out_inclusion) {
    LOGOS_CMOCK_RECORD("wallet_ffi_get_transaction_inclusion");
    if (!out_inclusion) {
        return FfiOperationError_NullPointer;
    }
    std::memcpy(MockWalletFfiCapture::lastLookupHash, tx_hash.data, 32);
    MockWalletFfiCapture::lastChainDeadlineMs = deadline_ms;
    *out_inclusion = FfiTransactionInclusion{};
    out_inclusion->status = FfiInclusionStatus_NotFound;
    const int err = LogosCMockStore::instance().getReturn<int>("wallet_ffi_get_transaction_inclusion");
    if (err == 0) {
        *out_inclusion = MockWalletFfiCapture::nextInclusion;
    } else if (err == FfiOperationError_InconsistentResponse) {
        out_inclusion->violation = MockWalletFfiCapture::nextViolation;
    }
    return static_cast<FfiOperationError>(err);
}

// === Bridge (L1 Bedrock <-> L2) ===

FfiOperationError wallet_ffi_bridge_withdraw(
    WalletHandle*, const FfiBytes32*, uint64_t, const FfiBytes32*, FfiTransferResult* out_result) {
    LOGOS_CMOCK_RECORD("wallet_ffi_bridge_withdraw");
    return fillTransferResult("wallet_ffi_bridge_withdraw", out_result);
}

// === Configuration ===

char* wallet_ffi_get_sequencer_addr(WalletHandle*) {
    LOGOS_CMOCK_RECORD("wallet_ffi_get_sequencer_addr");
    const char* addr = LOGOS_CMOCK_RETURN_STRING("wallet_ffi_get_sequencer_addr");
    return strdup((addr && *addr) ? addr : "127.0.0.1:3000");
}

// === Labels === 

LabelAvailability wallet_ffi_check_label_available(WalletHandle *handle, const char *label) {
    LOGOS_CMOCK_RECORD("wallet_ffi_check_label_available");
    const int err = LOGOS_CMOCK_RETURN(int, "wallet_ffi_check_label_available");

    LabelAvailability label_availablility;

    if (err == 0) {
        label_availablility.is_available = true;
    } else {
        label_availablility.is_available = false;
    }

    label_availablility.error = static_cast<FfiOperationError>(err);

    return label_availablility;
} 

FfiOperationError wallet_ffi_add_label(WalletHandle *handle, const char *label, FfiAccountIdWithPrivacy account_id_with_privacy) {
    LOGOS_CMOCK_RECORD("wallet_ffi_add_label");
    const int err = LOGOS_CMOCK_RETURN(int, "wallet_ffi_add_label");
    return static_cast<FfiOperationError>(err);
}

AccountIdResolvedFromLabel wallet_ffi_resolve_label(WalletHandle *handle, const char *label) {
    LOGOS_CMOCK_RECORD("wallet_ffi_resolve_label");
    const int err = LOGOS_CMOCK_RETURN(int, "wallet_ffi_resolve_label");
    FfiAccountIdWithPrivacy acc_id_with_privacy;
    AccountIdResolvedFromLabel acc_id_res;

    if (err == 0) {
        const uint8_t value = static_cast<uint8_t>(LOGOS_CMOCK_RETURN(int, "get_acc_id_associated_with_label"));
        for (int i = 0; i < 32; ++i) {
            acc_id_with_privacy.account_id.data[i] = value;
        }
    }

    acc_id_with_privacy.is_private = false;

    acc_id_res.account_id = acc_id_with_privacy;
    acc_id_res.error = static_cast<FfiOperationError>(err);

    return acc_id_res;
}

LabelList wallet_ffi_get_all_labels_for_account(WalletHandle *handle, FfiAccountIdWithPrivacy account_id_with_privacy) {
    LOGOS_CMOCK_RECORD("wallet_ffi_get_all_labels_for_account");
    const int err = LOGOS_CMOCK_RETURN(int, "wallet_ffi_get_all_labels_for_account");

    LabelList label_list;

    if (err == 0) {
        static std::vector<const char*> labelsData = { "Label1", "Label2" };

        label_list.labels_data = labelsData.data();
        label_list.labels_size = labelsData.size();
    } else {
        label_list.labels_data = nullptr;
        label_list.labels_size = 0;
    }

    label_list.error = static_cast<FfiOperationError>(err);

    return label_list;
}

FfiOperationError wallet_ffi_free_label_list(LabelList *label_list) {
    LOGOS_CMOCK_RECORD("wallet_ffi_free_label_list");
    if (label_list && label_list->labels_data) {
        free(const_cast<char**>(label_list->labels_data));
        label_list->labels_data = nullptr;
        label_list->labels_size = 0;
    }
}

// === Sequencer queries ===

PointerResult_FfiOption_FfiAccount_____FfiOperationError sequencer_ffi_query_account(const SequencerServiceFFI *sequencer,
                                                                                            FfiAccountId account_id) {
    LOGOS_CMOCK_RECORD("sequencer_ffi_query_account");
    // It is pointless to create an instance of mocked FFI type in this exact case.
    // All what is done with it is marshalling.
    PointerResult_FfiOption_FfiAccount_____FfiOperationError res;
    res.value = nullptr;
    res.error = FfiOperationError_InternalError;
    return res;
}

void primitves_ffi_free_ffi_account_opt(FfiOption_FfiAccount *val) {
    LOGOS_CMOCK_RECORD("primitves_ffi_free_ffi_account_opt");
}

PointerResult_FfiBlockOpt__FfiOperationError sequencer_ffi_query_block(const SequencerServiceFFI *sequencer,
                                                                              FfiBlockId block_id) {
    LOGOS_CMOCK_RECORD("sequencer_ffi_query_block");
    // It is pointless to create an instance of mocked FFI type in this exact case.
    // All what is done with it is marshalling.
    PointerResult_FfiBlockOpt__FfiOperationError res;
    res.value = nullptr;
    res.error = FfiOperationError_InternalError;
    return res;
}

void primitives_ffi_free_ffi_block_opt(FfiBlockOpt *val) {
    LOGOS_CMOCK_RECORD("primitives_ffi_free_ffi_block_opt");
}

PointerResult_FfiBlockOpt__FfiOperationError sequencer_ffi_query_block_by_hash(const SequencerServiceFFI *sequencer,
                                                                                      FfiHashType hash) {
    LOGOS_CMOCK_RECORD("sequencer_ffi_query_block_by_hash");
    // It is pointless to create an instance of mocked FFI type in this exact case.
    // All what is done with it is marshalling.
    PointerResult_FfiBlockOpt__FfiOperationError res;
    res.value = nullptr;
    res.error = FfiOperationError_InternalError;
    return res;
}

PointerResult_FfiOption_FfiTransaction_____FfiOperationError sequencer_ffi_query_transaction(const SequencerServiceFFI *sequencer,
                                                                                                    FfiHashType hash) {
    LOGOS_CMOCK_RECORD("sequencer_ffi_query_transaction");
    // It is pointless to create an instance of mocked FFI type in this exact case.
    // All what is done with it is marshalling.
    PointerResult_FfiOption_FfiTransaction_____FfiOperationError res;
    res.value = nullptr;
    res.error = FfiOperationError_InternalError;
    return res;
}

PointerResult_u64__FfiOperationError sequencer_ffi_query_block_by_tx_hash(const SequencerServiceFFI *sequencer,
                                                                             FfiHashType tx_hash) {
    LOGOS_CMOCK_RECORD("sequencer_ffi_query_block_by_tx_hash");
    PointerResult_u64__FfiOperationError res;
    res.value = nullptr;
    res.error = FfiOperationError_InternalError;
    return res;
}

void sequencer_ffi_free_query_block_id_by_transaction(uint64_t *val) {
    LOGOS_CMOCK_RECORD("sequencer_ffi_free_query_block_id_by_transaction");
}

void primitives_ffi_free_ffi_transaction_opt(FfiOption_FfiTransaction *val) {
    LOGOS_CMOCK_RECORD("primitives_ffi_free_ffi_transaction_opt");
}

PointerResult_FfiVec_FfiBlock_____FfiOperationError sequencer_ffi_query_block_vec(const SequencerServiceFFI *sequencer,
                                                                                         FfiOption_u64 before,
                                                                                         uint64_t limit) {
    LOGOS_CMOCK_RECORD("sequencer_ffi_query_block_vec");
    // It is pointless to create an instance of mocked FFI type in this exact case.
    // All what is done with it is marshalling.
    PointerResult_FfiVec_FfiBlock_____FfiOperationError res;
    res.value = nullptr;
    res.error = FfiOperationError_InternalError;
    return res;
}

void primitives_ffi_free_ffi_block_vec(FfiVec_FfiBlock *val) {
    LOGOS_CMOCK_RECORD("primitives_ffi_free_ffi_block_vec");
}

LastBlockIdResult sequencer_ffi_query_last_block(const SequencerServiceFFI *sequencer) {
    LOGOS_CMOCK_RECORD("sequencer_ffi_query_last_block");
    const int err = LOGOS_CMOCK_RETURN(int, "sequencer_ffi_query_last_block");
    LastBlockIdResult res;
    if (err == 0) {
        res.block_id = static_cast<uint64_t>(10);
        res.error = FfiOperationError_Success;
        res.is_some = true;
    } else {
        res.block_id = 0;
        res.is_some = false;
        res.error = FfiOperationError_InternalError;
    }
    return res;
}

ExecutorStatusResult sequencer_ffi_query_executor_status(const SequencerServiceFFI *sequencer) {
    LOGOS_CMOCK_RECORD("sequencer_ffi_query_executor_status");
    const int err = LOGOS_CMOCK_RETURN(int, "sequencer_ffi_query_executor_status");
    ExecutorStatusResult res{};
    if (err == 0) {
        res.state = FfiExecutorState_Online;
        res.height = 10;
        res.has_height = true;
        res.is_our_turn = true;
        res.error = FfiOperationError_Success;
    } else {
        res.error = FfiOperationError_InternalError;
    }
    return res;
}

PointerResult_FfiVec_FfiTransaction_____FfiOperationError sequencer_ffi_query_transactions_by_account(const SequencerServiceFFI *sequencer,
                                                                                                             FfiAccountId account_id,
                                                                                                             uint64_t offset,
                                                                                                             uint64_t limit) {
    LOGOS_CMOCK_RECORD("sequencer_ffi_query_transactions_by_account");
    // It is pointless to create an instance of mocked FFI type in this exact case.
    // All what is done with it is marshalling.
    PointerResult_FfiVec_FfiTransaction_____FfiOperationError res;
    res.value = nullptr;
    res.error = FfiOperationError_InternalError;
    return res;
}

void primitives_ffi_free_ffi_transaction_vec(FfiVec_FfiTransaction *val) {
    LOGOS_CMOCK_RECORD("primitives_ffi_free_ffi_transaction_vec");
}

} // extern "C"
