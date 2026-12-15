// Unit tests for LEZCoreModule.
// All core_ffi C functions are mocked at link time via mock_core_ffi.cpp.

#include <logos_test.h>
#include "lez_core_module.h"
#include "mocks/mock_core_ffi_capture.h"
#include "lez_core_ffi_marshalling.h"

#include <algorithm>
#include <unistd.h>
#include <fstream>
#include <filesystem>
#include <chrono>
#include <cstring>
#include <string>
#include <thread>

#include <nlohmann/json.hpp>

// 64-char hex string = 32 bytes (valid account id).
static const std::string VALID_ID = std::string(64, 'a');
static const std::string VALID_ID_2 = std::string(64, 'b');
// 32-char hex string = 16 bytes (valid amount / solution).
static const std::string VALID_U128 = std::string(32, '1');

// The impl returns serialized JSON strings (Qt-free). Parse them here so tests
// can assert on individual fields.
static nlohmann::json parseObject(const std::string& json) {
    return nlohmann::json::parse(json, nullptr, false);
}

// ============================================================================
// Wallet location
// ============================================================================

// Constructed directly, so no host has stamped a persistence path onto it. It
// must say so rather than invent one: a caller that receives a plausible-looking
// path here would write a wallet somewhere the host does not manage and will
// never clean up.
// Never "" -- that answer is reserved for a call that never arrived, so a caller
// can tell "no directory here" from "I could not reach you" and retry instead of
// writing a wallet somewhere it invented.
LOGOS_TEST(wallet_dir_reports_no_directory_without_a_provisioning_host) {
    LEZCoreModule module;
    LOGOS_ASSERT(!module.isContextReady());
    LOGOS_ASSERT_EQ(module.wallet_dir(), std::string(LEZ_NO_WALLET_DIR));
    LOGOS_ASSERT(!module.wallet_dir().empty());
}

// ============================================================================
// Account management
// ============================================================================

LOGOS_TEST(create_account_public_returns_hex_on_success) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const std::string id = module.create_account_public();
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_create_account_public"));
    // Mock fills the id with 0xAB bytes -> 64 hex chars ("ab" x 32).
    std::string expected;
    for (int i = 0; i < 32; ++i) expected += "ab";
    LOGOS_ASSERT_EQ(id, expected);
}

LOGOS_TEST(create_account_public_returns_empty_on_error) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("wallet_ffi_create_account_public").returns(static_cast<int>(FfiOperationError_InternalError));
    LEZCoreModule module;

    LOGOS_ASSERT_TRUE(module.create_account_public().empty());
}

LOGOS_TEST(create_account_private_returns_hex_on_success) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const std::string id = module.create_account_private();
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_create_account_private"));
    std::string expected;
    for (int i = 0; i < 32; ++i) expected += "cd";
    LOGOS_ASSERT_EQ(id, expected);
}

LOGOS_TEST(list_accounts_maps_entries) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("list_accounts_count").returns(3);
    LEZCoreModule module;

    const LogosList accounts = module.list_accounts();
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_list_accounts"));
    LOGOS_ASSERT_EQ(static_cast<int>(accounts.size()), 3);

    // entry 0 is public, entry 1 is private.
    std::string expectedId0;
    for (int i = 0; i < 32; ++i) expectedId0 += "10";
    LOGOS_ASSERT_TRUE(accounts[0]["is_public"].get<bool>());
    LOGOS_ASSERT_EQ(accounts[0]["account_id"].get<std::string>(), expectedId0);
    LOGOS_ASSERT_FALSE(accounts[1]["is_public"].get<bool>());
}

LOGOS_TEST(list_accounts_empty_on_error) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("wallet_ffi_list_accounts").returns(static_cast<int>(FfiOperationError_InternalError));
    LEZCoreModule module;

    LOGOS_ASSERT_EQ(static_cast<int>(module.list_accounts().size()), 0);
}

// ============================================================================
// Account queries
// ============================================================================

LOGOS_TEST(get_balance_invalid_hex_returns_empty) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    LOGOS_ASSERT_TRUE(module.get_balance("not-hex", true).empty());
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_get_balance"));
}

LOGOS_TEST(get_balance_returns_decimal_string) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("get_balance_value").returns(123456789);
    LEZCoreModule module;

    const std::string balance = module.get_balance(VALID_ID, true);
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_get_balance"));
    LOGOS_ASSERT_EQ(balance, std::string("123456789"));
}

LOGOS_TEST(get_balance_zero) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("get_balance_value").returns(0);
    LEZCoreModule module;

    LOGOS_ASSERT_EQ(module.get_balance(VALID_ID, false), std::string("0"));
}

LOGOS_TEST(get_account_public_returns_json) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.get_account_public(VALID_ID));
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_get_account_public"));
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_free_account_data"));
    LOGOS_ASSERT_EQ(obj["nonce"].get<std::string>(), std::string("1"));
    LOGOS_ASSERT_EQ(obj["actor_states"].size(), static_cast<size_t>(1));
    LOGOS_ASSERT_EQ(obj["actor_states"][0]["program"].get<std::string>(), std::string(64, 'a'));
    LOGOS_ASSERT_EQ(obj["actor_states"][0]["data"].get<std::string>(), std::string("0708"));
}

LOGOS_TEST(get_account_public_invalid_hex_returns_empty) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    LOGOS_ASSERT_TRUE(module.get_account_public("zz").empty());
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_get_account_public"));
}

LOGOS_TEST(get_public_account_initial_key_returns_hex) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    std::string expected;
    for (int i = 0; i < 32; ++i) expected += "be";
    LOGOS_ASSERT_EQ(module.get_public_account_initial_key(VALID_ID), expected);
}

LOGOS_TEST(get_private_account_keys_returns_json) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.get_private_account_keys(VALID_ID));
    std::string expected;
    for (int i = 0; i < 32; ++i) expected += "ef";
    LOGOS_ASSERT_EQ(obj["nullifier_public_key"].get<std::string>(), expected);
}

// ============================================================================
// Account encoding
// ============================================================================

LOGOS_TEST(account_id_to_base58_invalid_hex_returns_empty) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    LOGOS_ASSERT_TRUE(module.account_id_to_base58("xyz").empty());
}

LOGOS_TEST(account_id_to_base58_returns_string) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("wallet_ffi_account_id_to_base58").returns("SomeBase58Value");
    LEZCoreModule module;

    LOGOS_ASSERT_EQ(module.account_id_to_base58(VALID_ID), std::string("SomeBase58Value"));
}

LOGOS_TEST(account_id_from_base58_returns_hex) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    std::string expected;
    for (int i = 0; i < 32; ++i) expected += "5a";
    LOGOS_ASSERT_EQ(module.account_id_from_base58("anything"), expected);
}

LOGOS_TEST(account_id_from_base58_error_returns_empty) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("wallet_ffi_account_id_from_base58").returns(static_cast<int>(FfiOperationError_InternalError));
    LEZCoreModule module;

    LOGOS_ASSERT_TRUE(module.account_id_from_base58("anything").empty());
}

// ============================================================================
// Blockchain synchronisation
// ============================================================================

LOGOS_TEST(sync_to_block_forwards_value) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("wallet_ffi_sync_to_block").returns(7);
    LEZCoreModule module;

    LOGOS_ASSERT_EQ(module.sync_to_block(100), static_cast<int64_t>(7));
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_sync_to_block"));
}

LOGOS_TEST(get_last_synced_block_returns_value) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("last_synced_block_value").returns(55);
    LEZCoreModule module;

    LOGOS_ASSERT_EQ(module.get_last_synced_block(), static_cast<int64_t>(55));
}

LOGOS_TEST(get_last_synced_block_error_returns_zero) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("wallet_ffi_get_last_synced_block").returns(static_cast<int>(FfiOperationError_InternalError));
    LEZCoreModule module;

    LOGOS_ASSERT_EQ(module.get_last_synced_block(), static_cast<int64_t>(0));
}

LOGOS_TEST(get_current_block_height_returns_value) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("current_block_height_value").returns(999);
    LEZCoreModule module;

    LOGOS_ASSERT_EQ(module.get_current_block_height(), static_cast<int64_t>(999));
}

// ============================================================================
// Transfers / registration
// ============================================================================

LOGOS_TEST(transfer_public_success_json) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.transfer_public(VALID_ID, VALID_ID_2, VALID_U128, "", false));
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_transfer_public"));
    LOGOS_ASSERT_TRUE(obj["success"].get<bool>());
    LOGOS_ASSERT_EQ(obj["tx_hash"].get<std::string>(), std::string("0xmocktxhash"));
    LOGOS_ASSERT_TRUE(obj["error"].get<std::string>().empty());
}

LOGOS_TEST(transfer_public_invalid_hex_error_json) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.transfer_public("bad", VALID_ID_2, VALID_U128, "", false));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_FALSE(obj["error"].get<std::string>().empty());
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_transfer_public"));
}

LOGOS_TEST(transfer_public_invalid_amount_error_json) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.transfer_public(VALID_ID, VALID_ID_2, "ff", "", false));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_CONTAINS(obj["error"].get<std::string>(), std::string("amount"));
}

LOGOS_TEST(transfer_public_ffi_error_json) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("wallet_ffi_transfer_public").returns(static_cast<int>(FfiOperationError_InternalError));
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.transfer_public(VALID_ID, VALID_ID_2, VALID_U128, "", false));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_FALSE(obj["error"].get<std::string>().empty());
}

LOGOS_TEST(transfer_shielded_invalid_keys_json_error) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    // to_keys_json is not valid JSON object -> parse failure.
    const nlohmann::json obj = parseObject(module.transfer_shielded(VALID_ID, "not-json", VALID_U128, "", false));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_transfer_shielded"));
}

// A missing nullifier_public_key must not succeed with a zero key.
LOGOS_TEST(transfer_shielded_missing_nullifier_key_error) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.transfer_shielded(VALID_ID, "{}", VALID_U128, "", false));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_transfer_shielded"));
}

LOGOS_TEST(transfer_shielded_misspelled_nullifier_key_error) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const std::string keysJson = std::string("{\"nullifierPublicKey\":\"") + std::string(64, 'a') + "\"}";
    const nlohmann::json obj = parseObject(module.transfer_shielded(VALID_ID, keysJson, VALID_U128, "", false));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_transfer_shielded"));
}

LOGOS_TEST(transfer_shielded_abbreviated_nullifier_key_error) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const std::string keysJson = std::string("{\"nullifier_pubkey\":\"") + std::string(64, 'a') + "\"}";
    const nlohmann::json obj = parseObject(module.transfer_shielded(VALID_ID, keysJson, VALID_U128, "", false));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_transfer_shielded"));
}

LOGOS_TEST(transfer_shielded_nullifier_key_omitted_viewing_key_only_error) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const std::string keysJson = std::string("{\"viewing_public_key\":\"") + std::string(64, 'a') + "\"}";
    const nlohmann::json obj = parseObject(module.transfer_shielded(VALID_ID, keysJson, VALID_U128, "", false));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_transfer_shielded"));
}

LOGOS_TEST(transfer_shielded_nullifier_key_wrong_type_error) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const std::string keysJson = "{\"nullifier_public_key\": 12345}";
    const nlohmann::json obj = parseObject(module.transfer_shielded(VALID_ID, keysJson, VALID_U128, "", false));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_transfer_shielded"));
}

// A non-string viewing_public_key must be rejected, not treated as absent.
LOGOS_TEST(transfer_shielded_viewing_key_wrong_type_error) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const std::string keysJson = std::string("{\"nullifier_public_key\":\"") + std::string(64, 'a')
        + "\",\"viewing_public_key\": 12345}";
    const nlohmann::json obj = parseObject(module.transfer_shielded(VALID_ID, keysJson, VALID_U128, "", false));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_transfer_shielded"));
}

LOGOS_TEST(transfer_shielded_success_json) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const std::string keysJson = std::string("{\"nullifier_public_key\":\"") + std::string(64, 'a') + std::string("\"}");
    const nlohmann::json obj = parseObject(module.transfer_shielded(VALID_ID, keysJson, VALID_U128, "", false));
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_transfer_shielded"));
    LOGOS_ASSERT_TRUE(obj["success"].get<bool>());
}

// transfer_private shares the same parser, so it must reject a missing key too.
LOGOS_TEST(transfer_private_missing_nullifier_key_error) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.transfer_private(VALID_ID, "{}", VALID_U128, "", false));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_transfer_private"));
}

// ============================================================================
// Generic transactions
// ============================================================================

static bool bytesEqual(const FfiBytes32& bytes, uint8_t value) {
    for (uint8_t b : bytes.data)
        if (b != value)
            return false;
    return true;
}

static const std::string VALID_ID_C = std::string(64, 'c');
static const std::string VALID_ID_D = std::string(64, 'd');

LOGOS_TEST(send_generic_public_transaction_shard_override) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    module.send_generic_public_transaction({VALID_ID, VALID_ID_2}, 0, {true, false}, {}, VALID_ID_C, {VALID_ID_D, VALID_ID_C}, "", false);
    LOGOS_ASSERT_TRUE(bytesEqual(MockWalletFfiCapture::lastMentions[0].program_account_id, 0xDD));
    LOGOS_ASSERT_TRUE(bytesEqual(MockWalletFfiCapture::lastMentions[1].program_account_id, 0xCC));
}

LOGOS_TEST(send_generic_public_transaction_mentions_authorize) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    // Unset, the wallet strips every signer; signing_requirements only picks Public vs PublicNoSign.
    module.send_generic_public_transaction({VALID_ID, VALID_ID_2}, 0, {true, false}, {}, VALID_ID_C, {VALID_ID_D, VALID_ID_C}, "", false);
    LOGOS_ASSERT_EQ(MockWalletFfiCapture::lastMentions.size(), static_cast<size_t>(2));
    for (const FfiAccountMention& mention : MockWalletFfiCapture::lastMentions)
        LOGOS_ASSERT_TRUE(mention.authorizes);
}

LOGOS_TEST(send_generic_public_transaction_shard_size_mismatch_error_json) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(
        module.send_generic_public_transaction({VALID_ID, VALID_ID_2}, 0, {true, false}, {}, VALID_ID_C, {VALID_ID_D}, "", false)
    );
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_send_generic_public_transaction"));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
}

LOGOS_TEST(send_generic_public_transaction_signing_requirements_size_mismatch_error_json) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj =
        parseObject(module.send_generic_public_transaction({VALID_ID, VALID_ID_2}, 0, {true}, {}, VALID_ID_C, {}, "", false));
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_resolve_public_account"));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
}

LOGOS_TEST(send_generic_public_transaction_invalid_account_id_frees_resolved_identities) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj =
        parseObject(module.send_generic_public_transaction({VALID_ID, "bad"}, 0, {true, false}, {}, VALID_ID_C, {}, "", false));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_free_account_identity"));
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_send_generic_public_transaction"));
}

LOGOS_TEST(send_generic_private_transaction_invalid_actor_states_frees_resolved_identities) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const std::string root = R"({"kind": "disclosed", "account_id": ")" + VALID_ID_C + R"("})";
    const nlohmann::json obj =
        parseObject(module.send_generic_private_transaction({VALID_ID}, 0, {}, {0x7f}, root, {}, {}, {"bad"}, "", false));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_free_account_identity"));
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_send_generic_private_transaction"));
}

LOGOS_TEST(send_generic_private_transaction_disclosed_root_and_shadow_dependency) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const std::string root = R"({"kind": "disclosed", "account_id": ")" + VALID_ID_C + R"("})";
    const nlohmann::json obj = parseObject(module.send_generic_private_transaction(
        {VALID_ID}, 0, {1}, {0x7f, 'E'}, root, {{0x7f, 'F'}}, {R"({"kind": "shadow"})"}, {VALID_ID_C}, "", false
    ));
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_send_generic_private_transaction"));
    LOGOS_ASSERT_TRUE(obj["success"].get<bool>());

    const auto& programs = MockWalletFfiCapture::lastPrograms;
    LOGOS_ASSERT_EQ(programs.size(), static_cast<size_t>(2));
    LOGOS_ASSERT_EQ(programs[0].kind, FfiProgramKind_ProgramDisclosed);
    LOGOS_ASSERT_TRUE(bytesEqual(programs[0].account_id, 0xCC));
    LOGOS_ASSERT_EQ(programs[1].kind, FfiProgramKind_ProgramShadow);
    // Must not be mistaken for the root.
    LOGOS_ASSERT_TRUE(bytesEqual(MockWalletFfiCapture::lastMentions[0].program_account_id, 0xCC));
}

LOGOS_TEST(send_generic_private_transaction_undisclosed_dependency) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const std::string root = R"({"kind": "disclosed", "account_id": ")" + VALID_ID_C + R"("})";
    const std::string dep = R"({"kind": "undisclosed", "account_id": ")" + VALID_ID_D
        + R"(", "program_header": {"image_id_hex": ")" + VALID_ID + R"(", "program_first_segment_hex": ")"
        + VALID_ID_2 + R"(", "immutable": true}, "membership_proof": {"index": 3, "path": [")" + VALID_ID + R"("]}})";
    const nlohmann::json obj =
        parseObject(module.send_generic_private_transaction({VALID_ID}, 0, {}, {0x7f}, root, {{0x7f}}, {dep}, {VALID_ID_C}, "", false));
    LOGOS_ASSERT_TRUE(obj["success"].get<bool>());

    const FfiDependency& d = MockWalletFfiCapture::lastPrograms[1];
    LOGOS_ASSERT_EQ(d.kind, FfiProgramKind_ProgramUndisclosed);
    LOGOS_ASSERT_TRUE(bytesEqual(d.account_id, 0xDD));
    LOGOS_ASSERT_TRUE(bytesEqual(d.program_header.image_id, 0xAA));
    LOGOS_ASSERT_TRUE(bytesEqual(d.program_header.program_first_segment, 0xBB));
    LOGOS_ASSERT_TRUE(d.program_header.immutable);
    LOGOS_ASSERT_EQ(d.membership_proof.index, static_cast<uintptr_t>(3));
    LOGOS_ASSERT_EQ(d.membership_proof.path_len, static_cast<uintptr_t>(1));
}

LOGOS_TEST(send_generic_private_transaction_native_root_supplies_no_programs) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const std::string root = R"({"kind": "disclosed", "account_id": ")" + VALID_ID_C + R"("})";
    const nlohmann::json obj = parseObject(module.send_generic_private_transaction({VALID_ID}, 0, {}, {}, root, {}, {}, {VALID_ID_C}, "", false));
    LOGOS_ASSERT_TRUE(obj["success"].get<bool>());
    LOGOS_ASSERT_TRUE(MockWalletFfiCapture::lastPrograms.empty());
}

LOGOS_TEST(send_generic_private_transaction_shadow_root_requires_explicit_actor_states) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(
        module.send_generic_private_transaction({VALID_ID}, 0, {}, {0x7f}, R"({"kind": "shadow"})", {}, {}, {}, "", false)
    );
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_send_generic_private_transaction"));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
}

LOGOS_TEST(send_generic_private_transaction_invalid_kind_json_error) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    // Disclosed without account_id, undisclosed without header/proof, unknown kind.
    for (const std::string& root : std::vector<std::string>{R"({"kind": "disclosed"})",
                                   R"({"kind": "undisclosed", "account_id": ")" + VALID_ID_C + R"("})",
                                   R"({"kind": "public", "account_id": ")" + VALID_ID_C + R"("})"}) {
        const nlohmann::json obj =
            parseObject(module.send_generic_private_transaction({VALID_ID}, 0, {}, {0x7f}, root, {}, {}, {VALID_ID_C}, "", false));
        LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    }
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_send_generic_private_transaction"));
}

LOGOS_TEST(send_generic_private_transaction_dependency_kinds_size_mismatch_error) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const std::string root = R"({"kind": "disclosed", "account_id": ")" + VALID_ID_C + R"("})";
    const nlohmann::json obj =
        parseObject(module.send_generic_private_transaction({VALID_ID}, 0, {}, {0x7f}, root, {{0x7f}}, {}, {}, "", false));
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_send_generic_private_transaction"));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
}

// The keys of another user, as get_private_account_keys returns them.
static std::string foreignAccount(const std::string& extra = "") {
    return R"({"kind": "private_foreign", "nullifier_public_key": ")" + VALID_ID_C
        + R"(", "viewing_public_key": ")" + std::string(2 * 1184, 'e') + "\"" + extra + "}";
}

static std::string describedAccount(const std::string& kind, const std::string& account_id) {
    return R"({"kind": ")" + kind + R"(", "account_id": ")" + account_id + R"("})";
}

static nlohmann::json sendWithAccounts(LEZCoreModule& module, const std::vector<std::string>& accounts) {
    const std::string root = R"({"kind": "disclosed", "account_id": ")" + VALID_ID_C + R"("})";
    const std::vector<std::string> shard_ids(accounts.size(), VALID_ID_C);
    return parseObject(module.send_generic_private_transaction_with_accounts(accounts, 0, {}, {0x7f}, root, {}, {}, shard_ids, "", false));
}

LOGOS_TEST(send_generic_private_transaction_with_accounts_mentions_each_kind) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj = sendWithAccounts(
        module,
        {describedAccount("private_owned", VALID_ID),
         describedAccount("public_no_sign", VALID_ID_2),
         describedAccount("public", VALID_ID_2),
         foreignAccount()
         }
    );
    LOGOS_ASSERT_TRUE(obj["success"].get<bool>());
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_resolve_private_account"));
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_resolve_public_account"));

    const auto& mentions = MockWalletFfiCapture::lastMentions;
    LOGOS_ASSERT_EQ(mentions.size(), static_cast<size_t>(4));
    LOGOS_ASSERT_EQ(mentions[0].identity.kind, FfiAccountIdentityKind_PrivateOwned);
    LOGOS_ASSERT_EQ(mentions[1].identity.kind, FfiAccountIdentityKind_PublicNoSign);
    LOGOS_ASSERT_EQ(mentions[2].identity.kind, FfiAccountIdentityKind_Public);
    LOGOS_ASSERT_EQ(mentions[3].identity.kind, FfiAccountIdentityKind_PrivateForeign);
    LOGOS_ASSERT_TRUE(bytesEqual(mentions[3].identity.nullifier_public_key, 0xCC));

    const std::vector<uint8_t>& viewing_key = MockWalletFfiCapture::lastViewingPublicKeys[3];
    LOGOS_ASSERT_EQ(viewing_key.size(), static_cast<size_t>(1184));
    LOGOS_ASSERT_TRUE(std::all_of(viewing_key.begin(), viewing_key.end(), [](uint8_t b) { return b == 0xEE; }));
    // Every mention is of the called program's shard unless overridden, and authorizes.
    for (const FfiAccountMention& mention : mentions) {
        LOGOS_ASSERT_TRUE(bytesEqual(mention.program_account_id, 0xCC));
        LOGOS_ASSERT_TRUE(mention.authorizes);
    }
}

LOGOS_TEST(send_generic_private_transaction_with_accounts_never_frees_a_foreign_account_through_the_ffi) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    // Its viewing key is the module's own memory, which the FFI's free would release with Rust's allocator.
    LOGOS_ASSERT_TRUE(sendWithAccounts(module, {foreignAccount()})["success"].get<bool>());
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_free_account_identity"));
}

LOGOS_TEST(send_generic_private_transaction_with_accounts_frees_resolved_accounts_on_a_bad_entry) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const std::string short_viewing_key =
        R"({"kind": "private_foreign", "nullifier_public_key": ")" + VALID_ID_C + R"(", "viewing_public_key": "ee"})";
    const nlohmann::json obj =
        sendWithAccounts(module, {describedAccount("private_owned", VALID_ID), short_viewing_key});
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_free_account_identity"));
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_send_generic_private_transaction"));
}

LOGOS_TEST(send_generic_private_transaction_with_accounts_rejects_malformed_entries) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    for (const std::string& account : std::vector<std::string>{
             "not json",
             R"({"account_id": ")" + VALID_ID + R"("})",
             describedAccount("public_signer", VALID_ID),
             describedAccount("public_no_sign", "bad"),
             R"({"kind": "private_foreign", "viewing_public_key": ")" + std::string(2 * 1184, 'e') + R"("})"
             }) {
        const nlohmann::json obj = sendWithAccounts(module, {account});
        LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
        LOGOS_ASSERT_FALSE(obj["error"].get<std::string>().empty());
    }
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_send_generic_private_transaction"));
}

// ============================================================================
// Program deployment (program_loader)
// ============================================================================

LOGOS_TEST(send_program_deployment_transaction_success_json) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const std::vector<uint8_t> elf = {0x7f, 'E', 'L', 'F'};
    const nlohmann::json obj =
        parseObject(module.send_program_deployment_transaction(VALID_ID, {VALID_ID_2}, elf, true, VALID_ID, "", false));
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_program_loader_deploy"));
    LOGOS_ASSERT_TRUE(obj["success"].get<bool>());
}

LOGOS_TEST(send_program_deployment_transaction_invalid_payer_hex_error_json) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj =
        parseObject(module.send_program_deployment_transaction(VALID_ID, {VALID_ID_2}, {}, false, "bad", "", false));
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_program_loader_deploy"));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
}

LOGOS_TEST(send_program_deployment_transaction_invalid_segment_hex_error_json) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.send_program_deployment_transaction(VALID_ID, {"bad"}, {}, false, "", "", false));
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_program_loader_deploy"));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
}

// ============================================================================
// Bridge (L1 Bedrock <-> L2)
// ============================================================================

LOGOS_TEST(bridge_withdraw_success_json) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.bridge_withdraw(VALID_ID, VALID_ID_2, 100, "", false));
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_bridge_withdraw"));
    LOGOS_ASSERT_TRUE(obj["success"].get<bool>());
    LOGOS_ASSERT_EQ(obj["tx_hash"].get<std::string>(), std::string("0xmocktxhash"));
    LOGOS_ASSERT_TRUE(obj["error"].get<std::string>().empty());
}

LOGOS_TEST(bridge_withdraw_invalid_hex_error_json) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.bridge_withdraw("bad", VALID_ID_2, 100, "", false));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_FALSE(obj["error"].get<std::string>().empty());
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_bridge_withdraw"));
}

LOGOS_TEST(bridge_withdraw_ffi_error_json) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("wallet_ffi_bridge_withdraw").returns(static_cast<int>(FfiOperationError_InternalError));
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.bridge_withdraw(VALID_ID, VALID_ID_2, 100, "", false));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_FALSE(obj["error"].get<std::string>().empty());
}

// ============================================================================
// Wallet lifecycle
// ============================================================================

LOGOS_TEST(create_new_success_then_double_open_fails) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("wallet_ffi_create_new").returns(1); // non-null handle
    t.mockCFunction("sequencer_ffi_start_sequencer").returns(1);
    LEZCoreModule module;

    LOGOS_ASSERT_EQ(module.start_sequencer("/seq_home", ""), static_cast<int64_t>(FfiOperationError_Success));
    LOGOS_ASSERT_TRUE(!module.create_new("/cfg", "/store", "pw", false).empty());
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_create_new"));
    // Second attempt: already open.
    LOGOS_ASSERT_EQ(module.create_new("/cfg", "/store", "pw", false), "");
}

LOGOS_TEST(create_new_null_handle_returns_internal_error) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("wallet_ffi_create_new").returns(0); // null handle
    LEZCoreModule module;

    LOGOS_ASSERT_EQ(module.create_new("/cfg", "/store", "pw", false), "");
}

LOGOS_TEST(open_success) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("wallet_ffi_open").returns(static_cast<int>(FfiOperationError_Success));
    t.mockCFunction("sequencer_ffi_start_sequencer").returns(1);
    LEZCoreModule module;

    LOGOS_ASSERT_EQ(module.start_sequencer("/seq_home", ""), static_cast<int64_t>(FfiOperationError_Success));
    LOGOS_ASSERT_EQ(module.open("/cfg", "/store", "password", false), static_cast<int64_t>(FfiOperationError_Success));
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_open"));
}

// ============================================================================
// Fees and dry-run
// ============================================================================

LOGOS_TEST(send_without_options_leaves_wallet_fee_settings_alone) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.transfer_public(VALID_ID, VALID_ID_2, VALID_U128, "", false));
    LOGOS_ASSERT_TRUE(obj["success"].get<bool>());
    LOGOS_ASSERT_FALSE(obj["is_dry_run"].get<bool>());
    LOGOS_ASSERT_TRUE(obj["dry_run"].is_null());
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_set_fee_params"));
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_set_dry_run"));
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_set_allow_revert"));
}

LOGOS_TEST(dry_run_with_fee_params_applies_them_for_that_send_only) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const std::string fee = R"({"gas_limit": "500", "max_fee": "340282366920938463463374607431768211455", "tip": 7, "allow_revert": true})";
    const nlohmann::json obj = parseObject(module.transfer_public(VALID_ID, VALID_ID_2, VALID_U128, fee, true));

    // What the wallet held while the send ran.
    const MockWalletFfiCapture::FeeSettings& during = MockWalletFfiCapture::feeSettingsAtLastSend;
    LOGOS_ASSERT_TRUE(during.dry_run);
    LOGOS_ASSERT_TRUE(during.allow_revert);
    LOGOS_ASSERT_TRUE(during.has_fee_params);
    LOGOS_ASSERT_TRUE(during.fee_params.has_gas_limit);
    LOGOS_ASSERT_EQ(during.fee_params.gas_limit, static_cast<uint64_t>(500));
    LOGOS_ASSERT_EQ(during.fee_params.tip, static_cast<uint64_t>(7));
    LOGOS_ASSERT_TRUE(during.fee_params.has_max_fee);
    for (int i = 0; i < 16; ++i) {
        LOGOS_ASSERT_EQ(static_cast<int>(during.fee_params.max_fee.data[i]), 0xff);
    }
    LOGOS_ASSERT_FALSE(during.fee_params.has_payer);

    // And what it holds afterwards.
    const MockWalletFfiCapture::FeeSettings& after = MockWalletFfiCapture::feeSettings;
    LOGOS_ASSERT_FALSE(after.dry_run);
    LOGOS_ASSERT_FALSE(after.allow_revert);
    LOGOS_ASSERT_FALSE(after.has_fee_params);

    LOGOS_ASSERT_TRUE(obj["is_dry_run"].get<bool>());
    LOGOS_ASSERT_EQ(obj["tx_hash"].get<std::string>(), "");
    LOGOS_ASSERT_EQ(obj["dry_run"]["fee_at_head"].get<std::string>(), "42");
    LOGOS_ASSERT_EQ(obj["fee"]["kind"].get<std::string>(), "public");
    LOGOS_ASSERT_EQ(obj["fee"]["gas_limit"].get<std::string>(), "500");
}

LOGOS_TEST(fee_settings_are_cleared_when_the_send_fails) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("wallet_ffi_transfer_public").returns(static_cast<int>(FfiOperationError_InternalError));
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.transfer_public(VALID_ID, VALID_ID_2, VALID_U128, R"({"tip": "1"})", true));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_TRUE(MockWalletFfiCapture::feeSettingsAtLastSend.dry_run);
    LOGOS_ASSERT_FALSE(MockWalletFfiCapture::feeSettings.dry_run);
    LOGOS_ASSERT_FALSE(MockWalletFfiCapture::feeSettings.has_fee_params);
}

LOGOS_TEST(bad_fee_params_never_reach_the_wallet) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    for (const char* fee : {"not-json", "[]", R"({"max_fe": "1"})", R"({"gas_limit": "18446744073709551616"})", R"({"gas_limit": "-1"})", R"({"payer": "zz"})"}) {
        const nlohmann::json obj = parseObject(module.transfer_public(VALID_ID, VALID_ID_2, VALID_U128, fee, false));
        LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    }
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_set_fee_params"));
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_transfer_public"));
}

LOGOS_TEST(a_dry_run_that_cannot_be_enabled_does_not_send) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("wallet_ffi_set_dry_run").returns(static_cast<int>(FfiOperationError_InternalError));
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.transfer_public(VALID_ID, VALID_ID_2, VALID_U128, "", true));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_transfer_public"));
}

LOGOS_TEST(get_fee_state_returns_json) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json state = parseObject(module.get_fee_state());
    LOGOS_ASSERT_EQ(state["height"].get<std::string>(), "10");
    LOGOS_ASSERT_EQ(state["base_fee_exec"].get<std::string>(), "3");
}

// ============================================================================
// Sequencer start
// ============================================================================

namespace {
    // Spins until `done` holds; the sequencer start runs on its own thread.
    template <typename Done> bool waitUntil(Done done) {
        for (int i = 0; i < 400 && !done(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        return done();
    }
} // namespace

LOGOS_TEST(start_sequencer_reports_an_immediate_failure) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("sequencer_ffi_start_sequencer").returns(0); // null handle
    LEZCoreModule module;

    LOGOS_ASSERT_TRUE(module.start_sequencer("/seq_home", "") != 0);
    const nlohmann::json status = parseObject(module.getStatus());
    LOGOS_ASSERT_EQ(status["state"].get<std::string>(), "StartFailed");
    LOGOS_ASSERT_TRUE(module.getLastFinalizedBlockId().empty());
}

LOGOS_TEST(start_sequencer_returns_while_the_sequencer_is_still_coming_up) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("sequencer_ffi_start_sequencer").returns(1);
    LEZCoreModule module;

    MockWalletFfiCapture::holdSequencerStart = true;
    LOGOS_ASSERT_EQ(module.start_sequencer("/seq_home", ""), static_cast<int64_t>(FfiOperationError_Success));
    LOGOS_ASSERT_EQ(parseObject(module.getStatus())["state"].get<std::string>(), "Starting");
    LOGOS_ASSERT_TRUE(module.getLastFinalizedBlockId().empty());

    const int finishedBefore = MockWalletFfiCapture::sequencerStartsFinished;
    MockWalletFfiCapture::holdSequencerStart = false;
    LOGOS_ASSERT_TRUE(waitUntil([&] { return MockWalletFfiCapture::sequencerStartsFinished > finishedBefore; }));
    LOGOS_ASSERT_TRUE(waitUntil([&] { return !module.getLastFinalizedBlockId().empty(); }));
    LOGOS_ASSERT_EQ(parseObject(module.getStatus())["state"].get<std::string>(), "Online");
}

LOGOS_TEST(stopping_a_start_in_flight_stops_the_sequencer_once_it_is_up) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("sequencer_ffi_start_sequencer").returns(1);
    LEZCoreModule module;

    MockWalletFfiCapture::holdSequencerStart = true;
    LOGOS_ASSERT_EQ(module.start_sequencer("/seq_home", ""), static_cast<int64_t>(FfiOperationError_Success));
    LOGOS_ASSERT_EQ(module.stop_sequencer(), static_cast<int64_t>(FfiOperationError_Success));
    LOGOS_ASSERT_TRUE(module.getStatus().empty());
    // The storage is still held, so neither a new start nor a wipe may go ahead.
    LOGOS_ASSERT_TRUE(module.start_sequencer("/seq_home", "") != 0);
    LOGOS_ASSERT_TRUE(module.reset_storage("/cfg_seq", false) != 0);

    const int stopsBefore = MockWalletFfiCapture::sequencerStops;
    MockWalletFfiCapture::holdSequencerStart = false;
    LOGOS_ASSERT_TRUE(waitUntil([&] { return MockWalletFfiCapture::sequencerStops > stopsBefore; }));
    LOGOS_ASSERT_TRUE(waitUntil([&] { return module.start_sequencer("/seq_home", "") == 0; }));
}

LOGOS_TEST(get_status_reports_executor_state) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("sequencer_ffi_start_sequencer").returns(1);
    LEZCoreModule module;

    LOGOS_ASSERT_EQ(module.getStatus(), "");
    LOGOS_ASSERT_EQ(module.start_sequencer("/seq_home", ""), static_cast<int64_t>(FfiOperationError_Success));
    const nlohmann::json status = parseObject(module.getStatus());
    LOGOS_ASSERT_EQ(status["state"].get<std::string>(), "Online");
    LOGOS_ASSERT_EQ(status["height"].get<std::string>(), "10");
    LOGOS_ASSERT_TRUE(status["target_slot"].is_null());
    LOGOS_ASSERT_TRUE(status["is_our_turn"].get<bool>());
}

LOGOS_TEST(get_status_without_sequencer_is_empty) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    LOGOS_ASSERT_EQ(module.getStatus(), "");
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("sequencer_ffi_query_executor_status"));
}

// ============================================================================
// Sequencer lifecycle
// ============================================================================

LOGOS_TEST(start_sequencer_passes_home_and_json_through) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("sequencer_ffi_start_sequencer").returns(1);
    LEZCoreModule module;

    const std::string overrides = R"({"config": "/etc/seq.json", "create_channel": true})";
    LOGOS_ASSERT_EQ(module.start_sequencer("/seq_home", overrides), static_cast<int64_t>(FfiOperationError_Success));
    LOGOS_ASSERT_EQ(MockWalletFfiCapture::lastSequencerHome, "/seq_home");
    LOGOS_ASSERT_EQ(MockWalletFfiCapture::lastSequencerJson, overrides);
}

// Constructed directly, there is no persistence path for an empty home to default to.
LOGOS_TEST(start_sequencer_without_home_or_persistence_path_fails) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("sequencer_ffi_start_sequencer").returns(1);
    LEZCoreModule module;

    LOGOS_ASSERT_EQ(module.start_sequencer("", ""), static_cast<int64_t>(FfiOperationError_InvalidArgument));
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("sequencer_ffi_start_sequencer"));
}

LOGOS_TEST(setup_sequencer_passes_json_through_and_returns_channel_key_hex) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("sequencer_ffi_setup").returns(static_cast<int>(FfiOperationError_Success));
    LEZCoreModule module;

    const std::string args = R"({"config": "/etc/seq.json", "funding_public_key": "ab"})";
    std::string expected;
    for (int i = 0; i < 32; ++i) expected += "c5";
    LOGOS_ASSERT_EQ(module.setup_sequencer("/seq_home", args), expected);
    LOGOS_ASSERT_EQ(MockWalletFfiCapture::lastSequencerHome, "/seq_home");
    LOGOS_ASSERT_EQ(MockWalletFfiCapture::lastSequencerJson, args);
}

LOGOS_TEST(setup_sequencer_reports_failure_as_empty) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("sequencer_ffi_setup").returns(static_cast<int>(FfiOperationError_ConfigError));
    LEZCoreModule module;

    // E.g. an already set up home.
    LOGOS_ASSERT_EQ(module.setup_sequencer("/seq_home", R"({"config": "/c", "funding_public_key": "ab"})"), "");
    LOGOS_ASSERT_EQ(module.setup_sequencer("", "{}"), "");
}

LOGOS_TEST(is_sequencer_set_up_checks_for_the_setup_config) {
    LEZCoreModule module;
    const std::filesystem::path home =
        std::filesystem::temp_directory_path() / ("lez_core_set_up_" + std::to_string(::getpid()));
    std::filesystem::remove_all(home);
    std::filesystem::create_directories(home);

    // Keys alone, as an interrupted setup leaves them, are not set up.
    std::ofstream(home / "channel_signing_key") << "key";
    LOGOS_ASSERT_FALSE(module.is_sequencer_set_up(home.string()));
    std::ofstream(home / "sequencer_config.json") << "{}";
    LOGOS_ASSERT_TRUE(module.is_sequencer_set_up(home.string()));

    std::filesystem::remove_all(home);
    LOGOS_ASSERT_FALSE(module.is_sequencer_set_up(home.string()));
}

// Constructed directly, there is no persistence path for an empty home to default to.
LOGOS_TEST(is_sequencer_set_up_without_home_or_persistence_path_is_false) {
    LEZCoreModule module;
    LOGOS_ASSERT_FALSE(module.is_sequencer_set_up(""));
}

LOGOS_TEST(sequencer_is_healthy_needs_a_started_healthy_sequencer) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("sequencer_ffi_start_sequencer").returns(1);
    t.mockCFunction("sequencer_ffi_is_healthy").returns(1);
    LEZCoreModule module;

    LOGOS_ASSERT_FALSE(module.sequencer_is_healthy());
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("sequencer_ffi_is_healthy"));
    LOGOS_ASSERT_EQ(module.start_sequencer("/seq_home", ""), static_cast<int64_t>(FfiOperationError_Success));
    LOGOS_ASSERT_TRUE(module.sequencer_is_healthy());
}

LOGOS_TEST(save_forwards_return_code) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("wallet_ffi_save").returns(static_cast<int>(FfiOperationError_Success));
    LEZCoreModule module;

    LOGOS_ASSERT_EQ(module.save(), static_cast<int64_t>(FfiOperationError_Success));
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_save"));
}

// ============================================================================
// Configuration
// ============================================================================

LOGOS_TEST(get_sequencer_addr_returns_string) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("wallet_ffi_get_sequencer_addr").returns("10.0.0.1:9000");
    LEZCoreModule module;

    LOGOS_ASSERT_EQ(module.get_sequencer_addr(), std::string("10.0.0.1:9000"));
}

// ============================================================================
// Remote transaction and receipt lookups
// ============================================================================

namespace {

const std::string TX_HASH = std::string(62, 'a') + "0f";

FfiU128 u128Le(__uint128_t value) {
    FfiU128 out{};
    for (int i = 0; i < 16; ++i) {
        out.data[i] = static_cast<uint8_t>(value & 0xff);
        value >>= 8;
    }
    return out;
}

constexpr __uint128_t U128_MAX = ~static_cast<__uint128_t>(0);

void setNextReceipt(FfiReceiptStatus status, bool fee_exempt, __uint128_t fee_base, __uint128_t tip, __uint128_t refund) {
    FfiTransactionReceiptLookup lookup{};
    lookup.status = status;
    lookup.fee_exempt = fee_exempt;
    lookup.receipt.success = status == FfiReceiptStatus_Applied;
    lookup.receipt.fee.gas_exec = 0xFFFFFFFFFFFFFFFFull;
    lookup.receipt.fee.gas_stor = 7;
    lookup.receipt.fee.fee_base = u128Le(fee_base);
    lookup.receipt.fee.tip = u128Le(tip);
    lookup.receipt.fee.refund = u128Le(refund);
    MockWalletFfiCapture::nextReceiptLookup = lookup;
}

void resetLookupMocks() {
    MockWalletFfiCapture::nextReceiptLookup = FfiTransactionReceiptLookup{};
    MockWalletFfiCapture::nextTransactionFound = false;
    MockWalletFfiCapture::nextTransactionBlockId = 0;
    MockWalletFfiCapture::liveLookupTransactions = 0;
}

void assertEnvelope(const nlohmann::json& j) {
    LOGOS_ASSERT_EQ(j["reported_by"].get<std::string>(), std::string("sequencer"));
    LOGOS_ASSERT_EQ(j["finality"].get<std::string>(), std::string("unproven"));
}

} // namespace

LOGOS_TEST(lookups_refuse_malformed_hashes_without_calling_the_wallet) {
    auto t = LogosTestContext("logos_execution_zone");
    resetLookupMocks();
    LEZCoreModule module;
    for (const std::string& bad : {std::string(), std::string(63, 'a'), std::string(65, 'a'),
                                   std::string(63, 'a') + "g", "0x" + std::string(64, 'a'),
                                   " " + std::string(64, 'a'), std::string(64, 'a') + "\n",
                                   std::string(62, 'a') + std::string("\0b", 2)}) {
        const auto receipt = parseObject(module.get_transaction_receipt(bad));
        LOGOS_ASSERT_EQ(receipt["status"].get<std::string>(), std::string("error"));
        LOGOS_ASSERT_EQ(receipt["error"]["kind"].get<std::string>(), std::string("invalid_hash"));
        LOGOS_ASSERT_TRUE(receipt["tx_hash"].is_null());
        LOGOS_ASSERT_TRUE(receipt["receipt"].is_null());
        assertEnvelope(receipt);

        const auto tx = parseObject(module.get_transaction_by_hash(bad));
        LOGOS_ASSERT_EQ(tx["status"].get<std::string>(), std::string("error"));
        LOGOS_ASSERT_EQ(tx["error"]["kind"].get<std::string>(), std::string("invalid_hash"));
        LOGOS_ASSERT_TRUE(tx["transaction"].is_null());
    }
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_get_transaction_receipt"));
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_get_transaction"));
}

LOGOS_TEST(receipt_lookup_normalises_the_hash_it_passes_on) {
    auto t = LogosTestContext("logos_execution_zone");
    resetLookupMocks();
    LEZCoreModule module;
    const std::string upper = std::string(62, 'A') + "0F";
    const auto j = parseObject(module.get_transaction_receipt(upper));
    LOGOS_ASSERT_EQ(j["tx_hash"].get<std::string>(), TX_HASH);
    LOGOS_ASSERT_EQ(static_cast<int>(MockWalletFfiCapture::lastLookupHash[0]), 0xaa);
    LOGOS_ASSERT_EQ(static_cast<int>(MockWalletFfiCapture::lastLookupHash[31]), 0x0f);
}

LOGOS_TEST(applied_receipt_keeps_exact_u128_fees_and_charged_sum) {
    auto t = LogosTestContext("logos_execution_zone");
    resetLookupMocks();
    const __uint128_t base = static_cast<__uint128_t>(0xFFFFFFFFFFFFFFFFull) + 1; // 2^64
    setNextReceipt(FfiReceiptStatus_Applied, false, base, 5, 3);
    LEZCoreModule module;
    const auto j = parseObject(module.get_transaction_receipt(TX_HASH));
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("applied"));
    LOGOS_ASSERT_FALSE(j["fee_exempt"].get<bool>());
    LOGOS_ASSERT_TRUE(j["error"].is_null());
    assertEnvelope(j);
    const auto& r = j["receipt"];
    LOGOS_ASSERT_TRUE(r["success"].get<bool>());
    LOGOS_ASSERT_EQ(r["gas_exec"].get<std::string>(), std::string("18446744073709551615"));
    LOGOS_ASSERT_EQ(r["gas_stor"].get<std::string>(), std::string("7"));
    LOGOS_ASSERT_EQ(r["fee_base"].get<std::string>(), std::string("18446744073709551616"));
    LOGOS_ASSERT_EQ(r["tip"].get<std::string>(), std::string("5"));
    LOGOS_ASSERT_EQ(r["refund"].get<std::string>(), std::string("3"));
    LOGOS_ASSERT_EQ(r["charged"].get<std::string>(), std::string("18446744073709551621"));
}

LOGOS_TEST(receipt_fees_at_u128_max_stay_exact_and_overflowing_charged_is_null) {
    auto t = LogosTestContext("logos_execution_zone");
    resetLookupMocks();
    setNextReceipt(FfiReceiptStatus_Applied, false, U128_MAX, 1, U128_MAX);
    LEZCoreModule module;
    const auto r = parseObject(module.get_transaction_receipt(TX_HASH))["receipt"];
    LOGOS_ASSERT_EQ(r["fee_base"].get<std::string>(), std::string("340282366920938463463374607431768211455"));
    LOGOS_ASSERT_EQ(r["refund"].get<std::string>(), std::string("340282366920938463463374607431768211455"));
    LOGOS_ASSERT_TRUE(r["charged"].is_null());

    setNextReceipt(FfiReceiptStatus_Applied, false, U128_MAX - 1, 1, 0);
    const auto max = parseObject(module.get_transaction_receipt(TX_HASH))["receipt"];
    LOGOS_ASSERT_EQ(max["charged"].get<std::string>(), std::string("340282366920938463463374607431768211455"));
}

LOGOS_TEST(reverted_receipt_still_reports_its_charged_fee) {
    auto t = LogosTestContext("logos_execution_zone");
    resetLookupMocks();
    setNextReceipt(FfiReceiptStatus_Reverted, false, 1000, 25, 0);
    LEZCoreModule module;
    const auto j = parseObject(module.get_transaction_receipt(TX_HASH));
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("reverted"));
    LOGOS_ASSERT_FALSE(j["receipt"]["success"].get<bool>());
    LOGOS_ASSERT_EQ(j["receipt"]["charged"].get<std::string>(), std::string("1025"));
}

LOGOS_TEST(exempt_receipt_is_flagged) {
    auto t = LogosTestContext("logos_execution_zone");
    resetLookupMocks();
    setNextReceipt(FfiReceiptStatus_Applied, true, 0, 0, 0);
    MockWalletFfiCapture::nextReceiptLookup.receipt.fee.gas_exec = 0;
    MockWalletFfiCapture::nextReceiptLookup.receipt.fee.gas_stor = 0;
    LEZCoreModule module;
    const auto j = parseObject(module.get_transaction_receipt(TX_HASH));
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("applied"));
    LOGOS_ASSERT_TRUE(j["fee_exempt"].get<bool>());
    LOGOS_ASSERT_EQ(j["receipt"]["charged"].get<std::string>(), std::string("0"));
}

LOGOS_TEST(unknown_receipt_has_no_receipt_and_is_not_an_error) {
    auto t = LogosTestContext("logos_execution_zone");
    resetLookupMocks();
    // Even if the FFI left a stale exempt flag, an unknown receipt reports none.
    setNextReceipt(FfiReceiptStatus_Unknown, true, 9, 9, 9);
    LEZCoreModule module;
    const auto j = parseObject(module.get_transaction_receipt(TX_HASH));
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("unknown"));
    LOGOS_ASSERT_FALSE(j["fee_exempt"].get<bool>());
    LOGOS_ASSERT_TRUE(j["receipt"].is_null());
    LOGOS_ASSERT_TRUE(j["error"].is_null());
    assertEnvelope(j);
}

LOGOS_TEST(an_out_of_range_receipt_status_is_an_internal_error) {
    auto t = LogosTestContext("logos_execution_zone");
    resetLookupMocks();
    setNextReceipt(static_cast<FfiReceiptStatus>(7), false, 1, 1, 1);
    LEZCoreModule module;
    const auto j = parseObject(module.get_transaction_receipt(TX_HASH));
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("error"));
    LOGOS_ASSERT_EQ(j["error"]["kind"].get<std::string>(), std::string("internal"));
    LOGOS_ASSERT_TRUE(j["receipt"].is_null());
}

LOGOS_TEST(lookup_failures_are_classified_and_never_read_as_absent) {
    auto t = LogosTestContext("logos_execution_zone");
    struct Case { FfiOperationError code; const char* kind; };
    const Case cases[] = {
        {FfiOperationError_NetworkError, "transport"},
        {FfiOperationError_SerializationError, "decode"},
        {FfiOperationError_QueryError, "query"},
        {FfiOperationError_NullPointer, "wallet_unavailable"},
        {FfiOperationError_InternalError, "internal"},
    };
    for (const Case& c : cases) {
        resetLookupMocks();
        setNextReceipt(FfiReceiptStatus_Applied, false, 1, 1, 1);
        MockWalletFfiCapture::nextTransactionFound = true;
        t.mockCFunction("wallet_ffi_get_transaction_receipt").returns(static_cast<int>(c.code));
        t.mockCFunction("wallet_ffi_get_transaction").returns(static_cast<int>(c.code));
        LEZCoreModule module;

        const auto receipt = parseObject(module.get_transaction_receipt(TX_HASH));
        LOGOS_ASSERT_EQ(receipt["status"].get<std::string>(), std::string("error"));
        LOGOS_ASSERT_EQ(receipt["error"]["kind"].get<std::string>(), std::string(c.kind));
        LOGOS_ASSERT_EQ(receipt["error"]["ffi_error"].get<int>(), static_cast<int>(c.code));
        LOGOS_ASSERT_EQ(receipt["error"]["message"].get<std::string>(),
                        "get_transaction_receipt: wallet FFI error " + std::to_string(static_cast<int>(c.code)));
        LOGOS_ASSERT_TRUE(receipt["receipt"].is_null());
        LOGOS_ASSERT_EQ(receipt["tx_hash"].get<std::string>(), TX_HASH);

        const auto tx = parseObject(module.get_transaction_by_hash(TX_HASH));
        LOGOS_ASSERT_EQ(tx["status"].get<std::string>(), std::string("error"));
        LOGOS_ASSERT_EQ(tx["error"]["kind"].get<std::string>(), std::string(c.kind));
        LOGOS_ASSERT_TRUE(tx["transaction"].is_null());
        LOGOS_ASSERT_TRUE(tx["block_id"].is_null());
        LOGOS_ASSERT_EQ(MockWalletFfiCapture::liveLookupTransactions, 0);
    }
}

LOGOS_TEST(found_transaction_is_rendered_with_its_block_and_released) {
    auto t = LogosTestContext("logos_execution_zone");
    resetLookupMocks();
    MockWalletFfiCapture::nextTransactionFound = true;
    MockWalletFfiCapture::nextTransactionBlockId = 0xFFFFFFFFFFFFFFFFull;
    LEZCoreModule module;
    const auto j = parseObject(module.get_transaction_by_hash(TX_HASH));
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("found"));
    LOGOS_ASSERT_EQ(j["block_id"].get<std::string>(), std::string("18446744073709551615"));
    LOGOS_ASSERT_EQ(j["transaction"]["type"].get<std::string>(), std::string("Public"));
    LOGOS_ASSERT_EQ(j["transaction"]["hash"].get<std::string>(), TX_HASH);
    LOGOS_ASSERT_TRUE(j["error"].is_null());
    assertEnvelope(j);
    LOGOS_ASSERT_EQ(t.cFunctionCallCount("wallet_ffi_free_transaction_lookup"), 1);
    LOGOS_ASSERT_EQ(MockWalletFfiCapture::liveLookupTransactions, 0);
}

LOGOS_TEST(unknown_transaction_is_not_found_and_still_released) {
    auto t = LogosTestContext("logos_execution_zone");
    resetLookupMocks();
    LEZCoreModule module;
    const auto j = parseObject(module.get_transaction_by_hash(TX_HASH));
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("not_found"));
    LOGOS_ASSERT_TRUE(j["transaction"].is_null());
    LOGOS_ASSERT_TRUE(j["block_id"].is_null());
    LOGOS_ASSERT_TRUE(j["error"].is_null());
    LOGOS_ASSERT_EQ(t.cFunctionCallCount("wallet_ffi_free_transaction_lookup"), 1);
    LOGOS_ASSERT_EQ(MockWalletFfiCapture::liveLookupTransactions, 0);
}

LOGOS_TEST(repeated_lookups_do_not_leak) {
    auto t = LogosTestContext("logos_execution_zone");
    resetLookupMocks();
    MockWalletFfiCapture::nextTransactionFound = true;
    LEZCoreModule module;
    for (int i = 0; i < 50; ++i) {
        module.get_transaction_by_hash(TX_HASH);
    }
    LOGOS_ASSERT_EQ(MockWalletFfiCapture::liveLookupTransactions, 0);
    LOGOS_ASSERT_EQ(t.cFunctionCallCount("wallet_ffi_free_transaction_lookup"), 50);
}

LOGOS_TEST(lookups_leave_polling_untouched) {
    auto t = LogosTestContext("logos_execution_zone");
    resetLookupMocks();
    LEZCoreModule module;
    module.get_transaction_receipt(TX_HASH);
    module.get_transaction_by_hash(TX_HASH);
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_poll_transaction_status"));
    LOGOS_ASSERT_TRUE(module.poll_transaction_status(TX_HASH));
    LOGOS_ASSERT_TRUE(t.cFunctionCalled("wallet_ffi_poll_transaction_status"));
}

// ============================================================================
// T32-U2 remote block and chain-head discovery
// ============================================================================

namespace {

FfiChainProvenance provenanceOf(uint8_t zone, uint8_t endpoint, FfiZoneVerification verification = FfiZoneVerification_Configured) {
    FfiChainProvenance provenance{};
    provenance.endpoint_kind = FfiEndpointKind_Http;
    std::memset(provenance.endpoint_id.data, endpoint, 32);
    std::memset(provenance.endpoint_zone_id.data, zone, 32);
    provenance.endpoint_zone_verification = verification;
    provenance.block_zone_binding = FfiZoneBinding_Unbound;
    return provenance;
}


void assertUnboundCheckpoint(const nlohmann::json& j) {
    LOGOS_ASSERT_EQ(j["provenance"]["block_zone_binding"].get<std::string>(),
                    std::string("unbound"));
    LOGOS_ASSERT_EQ(j["checkpoint"]["verdict"].get<std::string>(),
                    std::string("unverified_zone"));
    LOGOS_ASSERT_TRUE(j["checkpoint"]["finalized_watermark"].is_null());
    LOGOS_ASSERT_TRUE(j["error"].is_null());
}

FfiBlockHeaderView viewOf(uint64_t id, uint8_t hash, FfiBedrockStatus status) {
    FfiBlockHeaderView view{};
    view.header.block_id = id;
    std::memset(view.header.hash.data, hash, 32);
    std::memset(view.header.prev_block_hash.data, 0x11, 32);
    view.header.timestamp = 1797290000123ull;
    view.bedrock_status = status;
    view.transaction_count = 5;
    view.receipt_count = 3;
    return view;
}

void resetChainMocks() {
    MockWalletFfiCapture::concurrentHeaderReplies.store(false);
    MockWalletFfiCapture::firstHeaderEntered.store(false);
    MockWalletFfiCapture::releaseFirstHeader.store(false);
    MockWalletFfiCapture::concurrentHeaderCalls.store(0);
    MockWalletFfiCapture::nextChainHead = FfiChainHead{};
    MockWalletFfiCapture::nextHeaderLookup = FfiBlockHeaderLookup{};
    MockWalletFfiCapture::nextBlockFound = false;
    MockWalletFfiCapture::nextBlock = MockWalletFfiCapture::MockBlockSpec{};
    MockWalletFfiCapture::nextProvenance = provenanceOf(0x5a, 0xa1);
    MockWalletFfiCapture::nextInclusion = FfiTransactionInclusion{};
    MockWalletFfiCapture::nextViolation = FfiChainViolation_None;
    MockWalletFfiCapture::liveBlockLookups = 0;
    MockWalletFfiCapture::lastChainDeadlineMs = 0;
}

void setHeader(uint64_t id, uint8_t hash, FfiBedrockStatus status, uint8_t endpoint = 0xa1, uint8_t zone = 0x5a,
               FfiZoneVerification verification = FfiZoneVerification_Configured) {
    FfiBlockHeaderLookup lookup{};
    lookup.found = true;
    lookup.view = viewOf(id, hash, status);
    lookup.provenance = provenanceOf(zone, endpoint, verification);
    MockWalletFfiCapture::nextHeaderLookup = lookup;
}

std::string hex32(uint8_t byte) {
    static const char digits[] = "0123456789abcdef";
    std::string one{digits[byte >> 4], digits[byte & 0x0f]};
    std::string out;
    for (int i = 0; i < 32; ++i)
        out += one;
    return out;
}

void assertChainEnvelope(const nlohmann::json& j) {
    LOGOS_ASSERT_EQ(j["reported_by"].get<std::string>(), std::string("sequencer"));
    LOGOS_ASSERT_EQ(j["finality"].get<std::string>(), std::string("unproven"));
    LOGOS_ASSERT_EQ(j["finality_source"].get<std::string>(), std::string("sequencer_reported"));
    LOGOS_ASSERT_FALSE(j.contains("proven"));
}

} // namespace

LOGOS_TEST(u2_chain_head_present_is_rendered_exactly_with_provenance) {
    auto t = LogosTestContext("logos_execution_zone");
    resetChainMocks();
    FfiChainHead head{};
    head.status = FfiChainHeadStatus_Present;
    head.head = viewOf(UINT64_MAX, 0x33, FfiBedrockStatus_Pending);
    head.provenance = provenanceOf(0x5a, 0xa1);
    MockWalletFfiCapture::nextChainHead = head;
    LEZCoreModule module;
    const auto j = parseObject(module.get_chain_head());
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("present"));
    assertChainEnvelope(j);
    LOGOS_ASSERT_EQ(j["head"]["block_id"].get<std::string>(), std::string("18446744073709551615"));
    LOGOS_ASSERT_EQ(j["head"]["hash"].get<std::string>(), hex32(0x33));
    LOGOS_ASSERT_EQ(j["head"]["prev_block_hash"].get<std::string>(), hex32(0x11));
    LOGOS_ASSERT_EQ(j["head"]["timestamp"].get<std::string>(), std::string("1797290000123"));
    LOGOS_ASSERT_EQ(j["head"]["bedrock_status"].get<std::string>(), std::string("pending"));
    LOGOS_ASSERT_EQ(j["head"]["transaction_count"].get<std::string>(), std::string("5"));
    LOGOS_ASSERT_EQ(j["head"]["receipt_count"].get<std::string>(), std::string("3"));
    LOGOS_ASSERT_EQ(j["provenance"]["endpoint_zone_id"].get<std::string>(), hex32(0x5a));
    LOGOS_ASSERT_EQ(j["provenance"]["endpoint_id"].get<std::string>(), hex32(0xa1));
    LOGOS_ASSERT_EQ(j["provenance"]["endpoint_zone_verification"].get<std::string>(), std::string("configured"));
    LOGOS_ASSERT_EQ(j["provenance"]["endpoint_kind"].get<std::string>(), std::string("http"));
    assertUnboundCheckpoint(j);
    LOGOS_ASSERT_EQ(MockWalletFfiCapture::lastChainDeadlineMs, static_cast<uint64_t>(30000));
}

LOGOS_TEST(u2_chain_head_empty_and_unsettled_are_not_errors) {
    auto t = LogosTestContext("logos_execution_zone");
    resetChainMocks();
    FfiChainHead head{};
    head.status = FfiChainHeadStatus_Empty;
    head.provenance = provenanceOf(0x5a, 0xa1);
    MockWalletFfiCapture::nextChainHead = head;
    LEZCoreModule module;
    auto j = parseObject(module.get_chain_head());
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("empty"));
    LOGOS_ASSERT_TRUE(j["head"].is_null());
    LOGOS_ASSERT_TRUE(j["error"].is_null());

    head.status = FfiChainHeadStatus_Unsettled;
    MockWalletFfiCapture::nextChainHead = head;
    j = parseObject(module.get_chain_head());
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("unsettled"));
    LOGOS_ASSERT_TRUE(j["error"].is_null());
    LOGOS_ASSERT_TRUE(j["head"].is_null());
}

LOGOS_TEST(u2_failures_are_classified_with_their_violation) {
    auto t = LogosTestContext("logos_execution_zone");
    struct Case { FfiOperationError code; const char* kind; };
    const Case cases[] = {
        {FfiOperationError_NetworkError, "transport"},
        {FfiOperationError_SerializationError, "decode"},
        {FfiOperationError_QueryError, "query"},
        {FfiOperationError_SequencerNotReady, "not_ready"},
        {FfiOperationError_InconsistentResponse, "inconsistent"},
        {FfiOperationError_InvalidArgument, "invalid_argument"},
        {FfiOperationError_NullPointer, "wallet_unavailable"},
        {FfiOperationError_InternalError, "internal"},
    };
    LOGOS_ASSERT_EQ(static_cast<int>(FfiOperationError_SequencerNotReady), 29);
    LOGOS_ASSERT_EQ(static_cast<int>(FfiOperationError_InconsistentResponse), 30);
    for (const Case& c : cases) {
        resetChainMocks();
        MockWalletFfiCapture::nextViolation = FfiChainViolation_SystemUpgradePlacement;
        MockWalletFfiCapture::nextBlockFound = true;
        MockWalletFfiCapture::nextBlock.roles = {FfiTransactionRole_Fee, FfiTransactionRole_Clock};
        for (const char* fn : {"wallet_ffi_get_chain_head", "wallet_ffi_get_block_header", "wallet_ffi_get_block",
                               "wallet_ffi_get_transaction_inclusion"}) {
            t.mockCFunction(fn).returns(static_cast<int>(c.code));
        }
        LEZCoreModule module;
        for (const std::string& reply : {module.get_chain_head(), module.get_block_header("3"), module.get_block("3"),
                                         module.get_transaction_inclusion(TX_HASH)}) {
            const auto j = parseObject(reply);
            LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("error"));
            LOGOS_ASSERT_EQ(j["error"]["kind"].get<std::string>(), std::string(c.kind));
            LOGOS_ASSERT_EQ(j["error"]["ffi_error"].get<int>(), static_cast<int>(c.code));
            if (c.code == FfiOperationError_InconsistentResponse) {
                LOGOS_ASSERT_EQ(j["error"]["violation"].get<std::string>(), std::string("system_upgrade_placement"));
            } else {
                LOGOS_ASSERT_TRUE(j["error"]["violation"].is_null());
            }
            assertChainEnvelope(j);
        }
        LOGOS_ASSERT_EQ(MockWalletFfiCapture::liveBlockLookups, 0);
    }
}

LOGOS_TEST(u2_t32_2_wrappers_report_the_new_classes) {
    auto t = LogosTestContext("logos_execution_zone");
    resetLookupMocks();
    t.mockCFunction("wallet_ffi_get_transaction").returns(static_cast<int>(FfiOperationError_InconsistentResponse));
    t.mockCFunction("wallet_ffi_get_transaction_receipt").returns(static_cast<int>(FfiOperationError_SequencerNotReady));
    LEZCoreModule module;
    LOGOS_ASSERT_EQ(parseObject(module.get_transaction_by_hash(TX_HASH))["error"]["kind"].get<std::string>(),
                    std::string("inconsistent"));
    LOGOS_ASSERT_EQ(parseObject(module.get_transaction_receipt(TX_HASH))["error"]["kind"].get<std::string>(),
                    std::string("not_ready"));
}

LOGOS_TEST(u2_block_ids_are_strict_decimal_u64) {
    auto t = LogosTestContext("logos_execution_zone");
    resetChainMocks();
    LEZCoreModule module;
    for (const std::string& bad : {std::string(), std::string(" 5"), std::string("5 "), std::string("+5"), std::string("-1"),
                                   std::string("05"), std::string("1e3"), std::string("0x10"), std::string("18446744073709551616"),
                                   std::string("99999999999999999999"), std::string("5\0", 2)}) {
        for (const std::string& reply : {module.get_block_header(bad), module.get_block(bad)}) {
            const auto j = parseObject(reply);
            LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("error"));
            LOGOS_ASSERT_EQ(j["error"]["kind"].get<std::string>(), std::string("invalid_block_id"));
            LOGOS_ASSERT_TRUE(j["block_id"].is_null());
        }
    }
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_get_block_header"));
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_get_block"));

    const auto zero = parseObject(module.get_block_header("0"));
    LOGOS_ASSERT_EQ(zero["status"].get<std::string>(), std::string("not_found"));
    LOGOS_ASSERT_EQ(zero["block_id"].get<std::string>(), std::string("0"));
    const auto max = parseObject(module.get_block_header("18446744073709551615"));
    LOGOS_ASSERT_EQ(max["block_id"].get<std::string>(), std::string("18446744073709551615"));
    LOGOS_ASSERT_EQ(MockWalletFfiCapture::lastChainBlockId, UINT64_MAX);
}

LOGOS_TEST(u2_block_header_found_and_not_found) {
    auto t = LogosTestContext("logos_execution_zone");
    resetChainMocks();
    setHeader(812, 0x44, FfiBedrockStatus_Safe);
    LEZCoreModule module;
    auto j = parseObject(module.get_block_header("812"));
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("found"));
    LOGOS_ASSERT_EQ(j["header"]["bedrock_status"].get<std::string>(), std::string("safe"));
    LOGOS_ASSERT_EQ(j["header"]["hash"].get<std::string>(), hex32(0x44));
    assertUnboundCheckpoint(j);
    assertChainEnvelope(j);

    FfiBlockHeaderLookup absent{};
    absent.provenance = provenanceOf(0x5a, 0xa1);
    MockWalletFfiCapture::nextHeaderLookup = absent;
    j = parseObject(module.get_block_header("813"));
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("not_found"));
    LOGOS_ASSERT_TRUE(j["header"].is_null());
}

LOGOS_TEST(u2_unknown_enum_values_are_internal_errors_not_coerced) {
    auto t = LogosTestContext("logos_execution_zone");
    resetChainMocks();
    setHeader(5, 0x44, static_cast<FfiBedrockStatus>(7));
    LEZCoreModule module;
    auto j = parseObject(module.get_block_header("5"));
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("error"));
    LOGOS_ASSERT_EQ(j["error"]["kind"].get<std::string>(), std::string("internal"));
    LOGOS_ASSERT_TRUE(j["header"].is_null());

    MockWalletFfiCapture::nextBlockFound = true;
    MockWalletFfiCapture::nextBlock.block_id = 5;
    MockWalletFfiCapture::nextBlock.roles = {static_cast<FfiTransactionRole>(9), FfiTransactionRole_Fee, FfiTransactionRole_Clock};
    MockWalletFfiCapture::nextBlock.receipts.resize(1);
    j = parseObject(module.get_block("5"));
    LOGOS_ASSERT_EQ(j["error"]["kind"].get<std::string>(), std::string("internal"));
    LOGOS_ASSERT_EQ(MockWalletFfiCapture::liveBlockLookups, 0);
}

LOGOS_TEST(u2_block_renders_roles_positions_and_receipts_and_is_released) {
    auto t = LogosTestContext("logos_execution_zone");
    resetChainMocks();
    MockWalletFfiCapture::nextBlockFound = true;
    auto& spec = MockWalletFfiCapture::nextBlock;
    spec.block_id = 9;
    spec.hash_byte = 0x77;
    spec.status = FfiBedrockStatus_Finalized;
    spec.roles = {FfiTransactionRole_User, FfiTransactionRole_BridgeDeposit, FfiTransactionRole_SystemUpgrade,
                  FfiTransactionRole_Fee, FfiTransactionRole_Clock};
    spec.receipts.resize(3);
    spec.receipts[0].success = false;
    const __uint128_t fee = static_cast<__uint128_t>(UINT64_MAX) * 3;
    for (int i = 0; i < 16; ++i)
        spec.receipts[0].fee.fee_base.data[i] = static_cast<uint8_t>(fee >> (8 * i));
    spec.receipts[1].success = true;
    spec.receipts[2].success = true;
    LEZCoreModule module;
    const auto j = parseObject(module.get_block("9"));
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("found"));
    const auto& block = j["block"];
    LOGOS_ASSERT_EQ(block["bedrock_status"].get<std::string>(), std::string("finalized"));
    LOGOS_ASSERT_EQ(block["transaction_count"].get<std::string>(), std::string("5"));
    LOGOS_ASSERT_EQ(block["transactions"].size(), static_cast<size_t>(5));
    const char* roles[] = {"user", "bridge_deposit", "system_upgrade", "fee", "clock"};
    for (size_t i = 0; i < 5; ++i) {
        LOGOS_ASSERT_EQ(block["transactions"][i]["position"].get<std::string>(), std::to_string(i));
        LOGOS_ASSERT_EQ(block["transactions"][i]["role"].get<std::string>(), std::string(roles[i]));
        LOGOS_ASSERT_EQ(block["transactions"][i]["receipt"].is_null(), i >= 3);
    }
    LOGOS_ASSERT_EQ(block["transactions"][0]["receipt"]["fee_base"].get<std::string>(),
                    std::string("55340232221128654845"));
    LOGOS_ASSERT_FALSE(block["transactions"][0]["receipt"]["success"].get<bool>());
    assertUnboundCheckpoint(j);
    LOGOS_ASSERT_EQ(MockWalletFfiCapture::liveBlockLookups, 0);
    LOGOS_ASSERT_EQ(t.cFunctionCallCount("wallet_ffi_free_block_lookup"), 1);
}

LOGOS_TEST(u2_misaligned_block_results_are_internal_errors_and_still_released) {
    auto t = LogosTestContext("logos_execution_zone");
    resetChainMocks();
    MockWalletFfiCapture::nextBlockFound = true;
    MockWalletFfiCapture::nextBlock.block_id = 9;
    MockWalletFfiCapture::nextBlock.roles = {FfiTransactionRole_User, FfiTransactionRole_Fee, FfiTransactionRole_Clock};
    MockWalletFfiCapture::nextBlock.receipts.resize(2);
    LEZCoreModule module;
    const auto j = parseObject(module.get_block("9"));
    LOGOS_ASSERT_EQ(j["error"]["kind"].get<std::string>(), std::string("internal"));
    LOGOS_ASSERT_TRUE(j["block"].is_null());
    LOGOS_ASSERT_EQ(MockWalletFfiCapture::liveBlockLookups, 0);
}

LOGOS_TEST(u2_not_found_and_error_block_results_are_released) {
    auto t = LogosTestContext("logos_execution_zone");
    resetChainMocks();
    LEZCoreModule module;
    const auto j = parseObject(module.get_block("4"));
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("not_found"));
    LOGOS_ASSERT_EQ(t.cFunctionCallCount("wallet_ffi_free_block_lookup"), 1);
    t.mockCFunction("wallet_ffi_get_block").returns(static_cast<int>(FfiOperationError_NetworkError));
    module.get_block("4");
    LOGOS_ASSERT_EQ(t.cFunctionCallCount("wallet_ffi_free_block_lookup"), 2);
    LOGOS_ASSERT_EQ(MockWalletFfiCapture::liveBlockLookups, 0);
}

LOGOS_TEST(u2_owned_block_results_are_released_when_an_exception_unwinds) {
    auto t = LogosTestContext("logos_execution_zone");
    resetChainMocks();
    MockWalletFfiCapture::nextBlock.roles = {FfiTransactionRole_Fee, FfiTransactionRole_Clock};
    bool caught = false;
    try {
        marshalling::FfiOwned<FfiBlockLookup, wallet_ffi_free_block_lookup> owned;
        MockWalletFfiCapture::fillMockBlockLookup(&owned.value);
        LOGOS_ASSERT_EQ(MockWalletFfiCapture::liveBlockLookups, 1);
        nlohmann::json bad = nlohmann::json::parse("{}");
        (void)bad.at("missing");  // throws nlohmann::json::out_of_range
    } catch (const nlohmann::json::exception&) {
        caught = true;
    }
    LOGOS_ASSERT_TRUE(caught);
    LOGOS_ASSERT_EQ(MockWalletFfiCapture::liveBlockLookups, 0);
}

LOGOS_TEST(u2_repeated_block_lookups_do_not_leak) {
    auto t = LogosTestContext("logos_execution_zone");
    resetChainMocks();
    MockWalletFfiCapture::nextBlockFound = true;
    MockWalletFfiCapture::nextBlock.block_id = 3;
    MockWalletFfiCapture::nextBlock.roles = {FfiTransactionRole_User, FfiTransactionRole_Fee, FfiTransactionRole_Clock};
    MockWalletFfiCapture::nextBlock.receipts.resize(1);
    LEZCoreModule module;
    for (int i = 0; i < 50; ++i) {
        module.get_block("3");
    }
    LOGOS_ASSERT_EQ(MockWalletFfiCapture::liveBlockLookups, 0);
    LOGOS_ASSERT_EQ(t.cFunctionCallCount("wallet_ffi_free_block_lookup"), 50);
}

LOGOS_TEST(u2_inclusion_found_unsettled_and_not_found) {
    auto t = LogosTestContext("logos_execution_zone");
    resetChainMocks();
    FfiTransactionInclusion inclusion{};
    inclusion.status = FfiInclusionStatus_Found;
    inclusion.block_id = 12;
    std::memset(inclusion.block_hash.data, 0x12, 32);
    inclusion.bedrock_status = FfiBedrockStatus_Pending;
    inclusion.position = 1;
    inclusion.role = FfiTransactionRole_User;
    inclusion.receipt.status = FfiReceiptStatus_Reverted;
    inclusion.receipt.receipt.fee.tip.data[0] = 9;
    inclusion.provenance = provenanceOf(0x5a, 0xa1);
    MockWalletFfiCapture::nextInclusion = inclusion;
    LEZCoreModule module;
    auto j = parseObject(module.get_transaction_inclusion(TX_HASH));
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("found"));
    LOGOS_ASSERT_EQ(j["block"]["block_id"].get<std::string>(), std::string("12"));
    LOGOS_ASSERT_EQ(j["block"]["hash"].get<std::string>(), hex32(0x12));
    LOGOS_ASSERT_EQ(j["position"].get<std::string>(), std::string("1"));
    LOGOS_ASSERT_EQ(j["role"].get<std::string>(), std::string("user"));
    LOGOS_ASSERT_EQ(j["outcome"].get<std::string>(), std::string("reverted"));
    LOGOS_ASSERT_EQ(j["receipt"]["tip"].get<std::string>(), std::string("9"));
    LOGOS_ASSERT_EQ(j["bedrock_status"].get<std::string>(), std::string("pending"));
    assertUnboundCheckpoint(j);
    assertChainEnvelope(j);

    inclusion.role = FfiTransactionRole_Fee;
    inclusion.receipt = FfiTransactionReceiptLookup{};
    inclusion.receipt.status = FfiReceiptStatus_Unknown;
    MockWalletFfiCapture::nextInclusion = inclusion;
    j = parseObject(module.get_transaction_inclusion(TX_HASH));
    LOGOS_ASSERT_EQ(j["role"].get<std::string>(), std::string("fee"));
    LOGOS_ASSERT_EQ(j["outcome"].get<std::string>(), std::string("none"));
    LOGOS_ASSERT_TRUE(j["receipt"].is_null());

    FfiTransactionInclusion unsettled{};
    unsettled.status = FfiInclusionStatus_Unsettled;
    unsettled.provenance = provenanceOf(0x5a, 0xa1);
    MockWalletFfiCapture::nextInclusion = unsettled;
    j = parseObject(module.get_transaction_inclusion(TX_HASH));
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("unsettled"));
    LOGOS_ASSERT_TRUE(j["error"].is_null());
    LOGOS_ASSERT_TRUE(j["block"].is_null());

    unsettled.status = FfiInclusionStatus_NotFound;
    MockWalletFfiCapture::nextInclusion = unsettled;
    j = parseObject(module.get_transaction_inclusion(TX_HASH));
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("not_found"));

    j = parseObject(module.get_transaction_inclusion("0x" + TX_HASH));
    LOGOS_ASSERT_EQ(j["error"]["kind"].get<std::string>(), std::string("invalid_hash"));
}

LOGOS_TEST(u2_conflicting_unbound_finalized_reports_establish_no_checkpoint) {
    auto t = LogosTestContext("logos_execution_zone");
    resetChainMocks();
    LEZCoreModule module;
    setHeader(20, 0xaa, FfiBedrockStatus_Finalized, 0xa1);
    const auto first = parseObject(module.get_block_header("20"));
    LOGOS_ASSERT_EQ(first["status"].get<std::string>(), std::string("found"));
    assertUnboundCheckpoint(first);

    setHeader(20, 0xbb, FfiBedrockStatus_Finalized, 0xb2);
    const auto second = parseObject(module.get_block_header("20"));
    LOGOS_ASSERT_EQ(second["status"].get<std::string>(), std::string("found"));
    LOGOS_ASSERT_EQ(second["header"]["hash"].get<std::string>(), hex32(0xbb));
    assertUnboundCheckpoint(second);
}

LOGOS_TEST(u2_concurrent_unbound_reports_never_establish_checkpoints) {
    auto t = LogosTestContext("logos_execution_zone");
    resetChainMocks();
    LEZCoreModule module;

    setHeader(20, 0xcc, FfiBedrockStatus_Pending, 0xa1);
    MockWalletFfiCapture::firstHeaderReply = MockWalletFfiCapture::nextHeaderLookup;
    setHeader(20, 0xaa, FfiBedrockStatus_Finalized, 0xb2);
    MockWalletFfiCapture::secondHeaderReply = MockWalletFfiCapture::nextHeaderLookup;
    MockWalletFfiCapture::concurrentHeaderReplies.store(true);

    auto waitFor = [](const std::atomic<bool>& flag) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!flag.load() && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::yield();
        }
        return flag.load();
    };
    std::string lagging_reply;
    std::string finalized_reply;
    std::atomic<bool> finalized_done{false};
    std::thread first([&] { lagging_reply = module.get_block_header("20"); });
    const bool first_entered = waitFor(MockWalletFfiCapture::firstHeaderEntered);
    std::thread second([&] {
        finalized_reply = module.get_block_header("20");
        finalized_done.store(true);
    });
    const bool finalized_before_release = waitFor(finalized_done);
    MockWalletFfiCapture::releaseFirstHeader.store(true);
    first.join();
    second.join();
    MockWalletFfiCapture::concurrentHeaderReplies.store(false);

    LOGOS_ASSERT_TRUE(first_entered);
    LOGOS_ASSERT_TRUE(finalized_before_release);

    const auto finalized = parseObject(finalized_reply);
    const auto lagging = parseObject(lagging_reply);
    LOGOS_ASSERT_EQ(finalized["status"].get<std::string>(), std::string("found"));
    LOGOS_ASSERT_EQ(lagging["status"].get<std::string>(), std::string("found"));
    assertUnboundCheckpoint(finalized);
    assertUnboundCheckpoint(lagging);
}

LOGOS_TEST(u2_unbound_reports_do_not_create_cross_endpoint_checkpoints) {
    auto t = LogosTestContext("logos_execution_zone");
    resetChainMocks();
    LEZCoreModule module;
    setHeader(30, 0xaa, FfiBedrockStatus_Finalized, 0xa1, 0x5a);
    assertUnboundCheckpoint(parseObject(module.get_block_header("30")));

    setHeader(25, 0xcc, FfiBedrockStatus_Pending, 0xb2, 0x5a);
    auto j = parseObject(module.get_block_header("25"));
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("found"));
    assertUnboundCheckpoint(j);

    FfiChainHead head{};
    head.status = FfiChainHeadStatus_Present;
    head.head = viewOf(30, 0xdd, FfiBedrockStatus_Finalized);
    head.provenance = provenanceOf(0x5a, 0xb2);
    MockWalletFfiCapture::nextChainHead = head;
    assertUnboundCheckpoint(parseObject(module.get_chain_head()));

    head.status = FfiChainHeadStatus_Empty;
    MockWalletFfiCapture::nextChainHead = head;
    j = parseObject(module.get_chain_head());
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("empty"));
    assertUnboundCheckpoint(j);
}

LOGOS_TEST(u2_an_unverified_zone_is_not_recorded) {
    auto t = LogosTestContext("logos_execution_zone");
    resetChainMocks();
    LEZCoreModule module;
    setHeader(30, 0xaa, FfiBedrockStatus_Finalized, 0xa1, 0x5a, FfiZoneVerification_Unverified);
    auto j = parseObject(module.get_block_header("30"));
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("found"));
    LOGOS_ASSERT_EQ(j["checkpoint"]["verdict"].get<std::string>(), std::string("unverified_zone"));
    LOGOS_ASSERT_EQ(j["provenance"]["endpoint_zone_verification"].get<std::string>(), std::string("unverified"));
    setHeader(30, 0xbb, FfiBedrockStatus_Pending, 0xa1, 0x5a);
    j = parseObject(module.get_block_header("30"));
    LOGOS_ASSERT_EQ(j["status"].get<std::string>(), std::string("found"));
    assertUnboundCheckpoint(j);
}
