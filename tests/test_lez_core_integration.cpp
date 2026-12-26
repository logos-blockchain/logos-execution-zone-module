// Integration tests for LEZCoreModule — uses the REAL wallet_ffi
// library. No mocking. Limited to network-free, wallet-handle-free pure functions
// so the suite stays deterministic and offline.
//
// Requires the real wallet library (and wallet_ffi.h header) in ../lib at build
// time. Skipped automatically when the library is not found (see CMakeLists.txt).

#include <logos_test.h>
#include "lez_core_module.h"
#include "private_receive_code_fixture.h"
#include <nlohmann/json.hpp>

#include <string>

// account_id_to_base58 and account_id_from_base58 are pure encoding helpers that
// do not require an open wallet, so they can be exercised against the real lib.
LOGOS_TEST(integration_account_id_base58_round_trip) {
    LEZCoreModule module;

    const std::string idHex = std::string(64, 'a');

    const std::string base58 = module.account_id_to_base58(idHex);
    LOGOS_ASSERT_FALSE(base58.empty());

    const std::string decodedHex = module.account_id_from_base58(base58);
    LOGOS_ASSERT_FALSE(decodedHex.empty());
    LOGOS_ASSERT_EQ(decodedHex, idHex);
}

LOGOS_TEST(integration_account_id_from_base58_rejects_garbage) {
    LEZCoreModule module;

    // Clearly invalid base58 input should not decode to a valid id.
    LOGOS_ASSERT_TRUE(module.account_id_from_base58("!!!not-base58!!!").empty());
}

LOGOS_TEST(integration_private_receive_code_matches_signed_native_vector) {
    using namespace PrivateReceiveFixture;
    LEZCoreModule module;
    const auto z = hex(zone, sizeof(zone));
    const auto a = hex(account, sizeof(account));
    const auto n = hex(npk, sizeof(npk));
    const auto v = hex(vpk, sizeof(vpk));
    LOGOS_ASSERT_EQ(module.encode_private_receive_code(z, a, n, v), std::string(code));
    const auto decoded = nlohmann::json::parse(module.decode_private_receive_code(z, code));
    LOGOS_ASSERT_EQ(decoded["account_id_hex"].get<std::string>(), a);
    LOGOS_ASSERT_EQ(decoded["zone_id_hex"].get<std::string>(), z);
    LOGOS_ASSERT_EQ(decoded["nullifier_public_key"].get<std::string>(), n);
    LOGOS_ASSERT_EQ(decoded["viewing_public_key"].get<std::string>(), v);
    LOGOS_ASSERT_EQ(decoded["recipient_fingerprint_hex"].get<std::string>(), hex(fingerprint,sizeof(fingerprint)));
    LOGOS_ASSERT_TRUE(module.encode_private_receive_code(z, std::string(64,'0'), n, v).empty());
    LOGOS_ASSERT_TRUE(module.encode_private_receive_code(z, a, n, std::string(2368,'f')).empty());
    LOGOS_ASSERT_TRUE(module.decode_private_receive_code(std::string(64,'3'), code).empty());
    const auto public_code = "tlez1qqqqwpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpcvh65hm";
    LOGOS_ASSERT_FALSE(module.decode_receive_code("testnet", public_code).empty());
    LOGOS_ASSERT_TRUE(module.decode_receive_code("testnet", code).empty());
    LOGOS_ASSERT_TRUE(module.decode_private_receive_code(z, public_code).empty());
}
