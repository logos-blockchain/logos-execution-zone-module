// Unit tests for LEZCoreModule.
// All core_ffi C functions are mocked at link time via mock_core_ffi.cpp.

#include <logos_test.h>
#include "lez_core_module.h"
#include "mocks/mock_core_ffi_capture.h"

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


// Known Schnorr initial-key/account-ID pair.
static const std::string FIRST_CREDIT_KEY =
    "07070707070707070707070707070707"
    "07070707070707070707070707070707";

static const std::string FIRST_CREDIT_RECIPIENT =
    "05632aee65b44d0049d2bdef740a5528d4174a379147586752b5a3943a7bf809";

LOGOS_TEST(initial_key_transfer_accepts_canonical_schnorr_encoding) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    for (bool dry_run : {false, true}) {
        const auto obj = parseObject(module.transfer_public_with_initial_key(
            VALID_ID, FIRST_CREDIT_RECIPIENT, "00" + FIRST_CREDIT_KEY,
            VALID_U128, "", dry_run));

        LOGOS_ASSERT_TRUE(obj["success"].get<bool>());

        const auto& identity = MockWalletFfiCapture::lastRecipientIdentity;
        LOGOS_ASSERT_EQ(identity.kind, FfiAccountIdentityKind_PublicForeign);
        LOGOS_ASSERT_EQ(identity.initial_key.key_type, FfiKeyType_Schnorr);

        for (int i = 0; i < 32; ++i) {
            LOGOS_ASSERT_EQ(
                static_cast<int>(identity.initial_key.key_commitment.data[i]), 7);
            LOGOS_ASSERT_EQ(
                static_cast<unsigned long>(identity.account_id.data[i]),
                std::stoul(FIRST_CREDIT_RECIPIENT.substr(i * 2, 2), nullptr, 16));
        }
    }

    LOGOS_ASSERT_TRUE(t.cFunctionCalled("wallet_ffi_transfer_public_with_initial_key_checked"));
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_transfer_public_with_initial_key"));
}

LOGOS_TEST(initial_key_transfer_rejects_invalid_canonical_encoding) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    for (const std::string& key : {
        "01" + FIRST_CREDIT_KEY,
        "ff" + FIRST_CREDIT_KEY,
        "0x" + FIRST_CREDIT_KEY,
        "00" + FIRST_CREDIT_KEY.substr(1),
        "00" + FIRST_CREDIT_KEY + "0",
        "00" + FIRST_CREDIT_KEY.substr(0, 63) + "g",
        "00" + FIRST_CREDIT_KEY + " ",
        FIRST_CREDIT_KEY.substr(1)
    }) {
        for (bool dry_run : {false, true}) {
            const auto obj = parseObject(module.transfer_public_with_initial_key(
                VALID_ID, FIRST_CREDIT_RECIPIENT, key,
                VALID_U128, "", dry_run));

            LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
            LOGOS_ASSERT_CONTAINS(
                obj["error"].get<std::string>(), std::string("initial key"));
        }
    }

    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_transfer_public_with_initial_key_checked"));
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_transfer_public_with_initial_key"));
}

LOGOS_TEST(initial_key_transfer_public_success_json) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.transfer_public_with_initial_key(VALID_ID, FIRST_CREDIT_RECIPIENT, FIRST_CREDIT_KEY, VALID_U128, "", false));
    LOGOS_ASSERT(t.cFunctionCalled("wallet_ffi_transfer_public_with_initial_key_checked"));
    const auto& identity = MockWalletFfiCapture::lastRecipientIdentity;
    LOGOS_ASSERT_EQ(identity.kind, FfiAccountIdentityKind_PublicForeign);

    for (int i = 0; i < 32; ++i) {
        const auto expected = std::stoul(
            FIRST_CREDIT_RECIPIENT.substr(i * 2, 2), nullptr, 16);
        LOGOS_ASSERT_EQ(
            static_cast<unsigned long>(identity.account_id.data[i]), expected);
    }

    const auto& key = MockWalletFfiCapture::lastRecipientInitialKey;
    LOGOS_ASSERT_EQ(key.key_type, FfiKeyType_Schnorr);
    for (int i = 0; i < 32; ++i) {
        const auto expected = std::stoul(
            FIRST_CREDIT_KEY.substr(i * 2, 2), nullptr, 16);
        LOGOS_ASSERT_EQ(
            static_cast<unsigned long>(key.key_commitment.data[i]), expected);
    }
    LOGOS_ASSERT_TRUE(obj["success"].get<bool>());
    LOGOS_ASSERT_EQ(obj["tx_hash"].get<std::string>(), std::string("0xmocktxhash"));
    LOGOS_ASSERT_TRUE(obj["error"].get<std::string>().empty());
}

LOGOS_TEST(initial_key_transfer_public_invalid_hex_error_json) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.transfer_public_with_initial_key("bad", FIRST_CREDIT_RECIPIENT, FIRST_CREDIT_KEY, VALID_U128, "", false));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_FALSE(obj["error"].get<std::string>().empty());
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_transfer_public_with_initial_key_checked"));
}

LOGOS_TEST(initial_key_transfer_public_invalid_amount_error_json) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.transfer_public_with_initial_key(VALID_ID, FIRST_CREDIT_RECIPIENT, FIRST_CREDIT_KEY, "ff", "", false));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_CONTAINS(obj["error"].get<std::string>(), std::string("amount"));
}

LOGOS_TEST(initial_key_transfer_public_ffi_error_json) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("wallet_ffi_transfer_public_with_initial_key_checked").returns(static_cast<int>(FfiOperationError_InternalError));
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.transfer_public_with_initial_key(VALID_ID, FIRST_CREDIT_RECIPIENT, FIRST_CREDIT_KEY, VALID_U128, "", false));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_FALSE(obj["error"].get<std::string>().empty());
}

LOGOS_TEST(initial_key_dry_run_with_fee_params_applies_them_for_that_send_only) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const std::string fee = R"({"gas_limit": "500", "max_fee": "340282366920938463463374607431768211455", "tip": 7, "allow_revert": true})";
    const nlohmann::json obj = parseObject(module.transfer_public_with_initial_key(VALID_ID, FIRST_CREDIT_RECIPIENT, FIRST_CREDIT_KEY, VALID_U128, fee, true));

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

LOGOS_TEST(initial_key_fee_settings_are_cleared_when_the_send_fails) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("wallet_ffi_transfer_public_with_initial_key_checked").returns(static_cast<int>(FfiOperationError_InternalError));
    LEZCoreModule module;

    const nlohmann::json obj = parseObject(module.transfer_public_with_initial_key(VALID_ID, FIRST_CREDIT_RECIPIENT, FIRST_CREDIT_KEY, VALID_U128, R"({"tip": "1"})", true));
    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_TRUE(MockWalletFfiCapture::feeSettingsAtLastSend.dry_run);
    LOGOS_ASSERT_FALSE(MockWalletFfiCapture::feeSettings.dry_run);
    LOGOS_ASSERT_FALSE(MockWalletFfiCapture::feeSettings.has_fee_params);
}

LOGOS_TEST(initial_key_transfer_rejects_invalid_recipient) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    for (const std::string& key : {
        std::string(""),
        std::string(62, 'a'),
        std::string(66, 'a'),
        std::string(64, 'z')
    }) {
        const nlohmann::json obj = parseObject(
            module.transfer_public_with_initial_key(
                VALID_ID, FIRST_CREDIT_RECIPIENT, key, VALID_U128, "", false));
        LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    }
    LOGOS_ASSERT_FALSE(t.cFunctionCalled("wallet_ffi_transfer_public_with_initial_key_checked"));
}


LOGOS_TEST(initial_key_transfer_rejects_invalid_expected_recipient) {
    auto t = LogosTestContext("logos_execution_zone");
    LEZCoreModule module;

    const auto obj = parseObject(module.transfer_public_with_initial_key(
        VALID_ID, "bad", FIRST_CREDIT_KEY, VALID_U128, "", false));

    LOGOS_ASSERT_FALSE(obj["success"].get<bool>());
    LOGOS_ASSERT_CONTAINS(
        obj["error"].get<std::string>(), std::string("expected recipient"));
    LOGOS_ASSERT_FALSE(
        t.cFunctionCalled("wallet_ffi_transfer_public_with_initial_key_checked"));
}

LOGOS_TEST(initial_key_transfer_propagates_recipient_mismatch) {
    auto t = LogosTestContext("logos_execution_zone");
    t.mockCFunction("wallet_ffi_transfer_public_with_initial_key_checked")
        .returns(static_cast<int>(FfiOperationError_InvalidAccountId));

    LEZCoreModule module;

    for (bool dry_run : {false, true}) {
        const auto obj = parseObject(module.transfer_public_with_initial_key(
            VALID_ID, VALID_ID_2, FIRST_CREDIT_KEY,
            VALID_U128, "", dry_run));

        LOGOS_ASSERT_FALSE(obj["success"].get<bool>());

        const auto& identity = MockWalletFfiCapture::lastRecipientIdentity;
        for (int i = 0; i < 32; ++i) {
            LOGOS_ASSERT_EQ(
                static_cast<int>(identity.account_id.data[i]), 0xbb);
        }
    }

    LOGOS_ASSERT_TRUE(
        t.cFunctionCalled("wallet_ffi_transfer_public_with_initial_key_checked"));
    LOGOS_ASSERT_FALSE(
        t.cFunctionCalled("wallet_ffi_transfer_public_with_initial_key"));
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
// Account transaction pagination
// ============================================================================

namespace {
struct AccountQueryFixture {
    AccountQueryFixture() {
        MockWalletFfiCapture::resetAccountQuery();
    }
    ~AccountQueryFixture() {
        MockWalletFfiCapture::resetAccountQuery();
    }
};
}

LOGOS_TEST(account_transactions_preserve_offset_and_order_across_pages) {
    auto t = LogosTestContext("logos_execution_zone");
    AccountQueryFixture fixture;
    using namespace MockWalletFfiCapture;

    t.mockCFunction("sequencer_ffi_start_sequencer").returns(1);
    LEZCoreModule module;
    LOGOS_ASSERT_EQ(module.start_sequencer("/seq_home", ""), int64_t(0));
    LOGOS_ASSERT_TRUE(waitUntil([&] {
        return !module.getLastFinalizedBlockId().empty();
    }));

    accountQueryTransactionCount = 300;

    const auto result = parseObject(
        module.getTransactionsByAccount(VALID_ID, "95", "110"));

    LOGOS_ASSERT_TRUE(result.is_array());
    LOGOS_ASSERT_EQ(result.size(), size_t(110));

    LOGOS_ASSERT_EQ(result.front()["hash"].get<std::string>().substr(0, 4),
                    std::string("5f00"));
    LOGOS_ASSERT_EQ(result.back()["hash"].get<std::string>().substr(0, 4),
                    std::string("cc00"));

    LOGOS_ASSERT_TRUE(result.front()["receipt"].is_null());
    LOGOS_ASSERT_TRUE(result.front()["block_id"].is_null());

    LOGOS_ASSERT_EQ(accountQueryCalls.size(), size_t(3));
    LOGOS_ASSERT_EQ(accountQueryCalls[0].limit, uint64_t(100));
    LOGOS_ASSERT_EQ(accountQueryCalls[1].limit, uint64_t(100));
    LOGOS_ASSERT_EQ(accountQueryCalls[2].limit, uint64_t(5));

    LOGOS_ASSERT_FALSE(accountQueryCalls[0].cursor.is_some);
    LOGOS_ASSERT_EQ(accountQueryCalls[1].cursor.tx, uint64_t(100));
    LOGOS_ASSERT_EQ(accountQueryCalls[2].cursor.tx, uint64_t(200));

    for (const auto& call : accountQueryCalls) {
        LOGOS_ASSERT_FALSE(call.newestFirst);
    }

    LOGOS_ASSERT_EQ(accountQueryAllocations, 3);
    LOGOS_ASSERT_EQ(accountQueryFrees, 3);
}

LOGOS_TEST(account_transactions_exhausted_history_and_zero_limit) {
    auto t = LogosTestContext("logos_execution_zone");
    AccountQueryFixture fixture;
    using namespace MockWalletFfiCapture;

    t.mockCFunction("sequencer_ffi_start_sequencer").returns(1);
    LEZCoreModule module;
    LOGOS_ASSERT_EQ(module.start_sequencer("/seq_home", ""), int64_t(0));
    LOGOS_ASSERT_TRUE(waitUntil([&] {
        return !module.getLastFinalizedBlockId().empty();
    }));

    accountQueryTransactionCount = 120;

    const auto result = parseObject(
        module.getTransactionsByAccount(VALID_ID, "115", "100"));

    LOGOS_ASSERT_TRUE(result.is_array());
    LOGOS_ASSERT_EQ(result.size(), size_t(5));

    LOGOS_ASSERT_EQ(
        module.getTransactionsByAccount(VALID_ID, "200", "10"),
        std::string("[]"));

    const auto callsBefore = accountQueryCalls.size();

    LOGOS_ASSERT_EQ(
        module.getTransactionsByAccount(VALID_ID, "0", "0"),
        std::string("[]"));

    LOGOS_ASSERT_EQ(accountQueryCalls.size(), callsBefore);
    LOGOS_ASSERT_EQ(accountQueryAllocations, accountQueryFrees);
}

LOGOS_TEST(account_transactions_discard_partial_results_on_ffi_error) {
    auto t = LogosTestContext("logos_execution_zone");
    AccountQueryFixture fixture;
    using namespace MockWalletFfiCapture;

    t.mockCFunction("sequencer_ffi_start_sequencer").returns(1);
    LEZCoreModule module;
    LOGOS_ASSERT_EQ(module.start_sequencer("/seq_home", ""), int64_t(0));
    LOGOS_ASSERT_TRUE(waitUntil([&] {
        return !module.getLastFinalizedBlockId().empty();
    }));

    accountQueryTransactionCount = 300;
    accountQueryFailAt = 2;

    LOGOS_ASSERT_TRUE(
        module.getTransactionsByAccount(VALID_ID, "0", "200").empty());

    LOGOS_ASSERT_EQ(accountQueryCalls.size(), size_t(2));
    LOGOS_ASSERT_EQ(accountQueryAllocations, 1);
    LOGOS_ASSERT_EQ(accountQueryFrees, 1);
}

LOGOS_TEST(account_transactions_reject_nonadvancing_cursor) {
    auto t = LogosTestContext("logos_execution_zone");
    AccountQueryFixture fixture;
    using namespace MockWalletFfiCapture;

    t.mockCFunction("sequencer_ffi_start_sequencer").returns(1);
    LEZCoreModule module;
    LOGOS_ASSERT_EQ(module.start_sequencer("/seq_home", ""), int64_t(0));
    LOGOS_ASSERT_TRUE(waitUntil([&] {
        return !module.getLastFinalizedBlockId().empty();
    }));

    accountQueryTransactionCount = 500;
    accountQueryStall = true;

    LOGOS_ASSERT_TRUE(
        module.getTransactionsByAccount(VALID_ID, "0", "300").empty());

    LOGOS_ASSERT_EQ(accountQueryCalls.size(), size_t(2));
    LOGOS_ASSERT_EQ(accountQueryAllocations, 2);
    LOGOS_ASSERT_EQ(accountQueryFrees, 2);
}

LOGOS_TEST(account_transactions_reject_oversized_page) {
    auto t = LogosTestContext("logos_execution_zone");
    AccountQueryFixture fixture;
    using namespace MockWalletFfiCapture;

    t.mockCFunction("sequencer_ffi_start_sequencer").returns(1);
    LEZCoreModule module;
    LOGOS_ASSERT_EQ(module.start_sequencer("/seq_home", ""), int64_t(0));
    LOGOS_ASSERT_TRUE(waitUntil([&] {
        return !module.getLastFinalizedBlockId().empty();
    }));

    accountQueryTransactionCount = 300;
    accountQueryOversized = true;

    LOGOS_ASSERT_TRUE(
        module.getTransactionsByAccount(VALID_ID, "0", "10").empty());

    LOGOS_ASSERT_EQ(accountQueryAllocations, 1);
    LOGOS_ASSERT_EQ(accountQueryFrees, 1);
}
