// Standalone native C++ module-interface smoke test against the signed
// experimental LEZ library, never an actual user's wallet.
#include "lez_core_module.h"
#include "private_receive_code_fixture.h"
#include <nlohmann/json.hpp>
#include <cassert>
#include <iostream>
#include <string>

int main() {
    using namespace PrivateReceiveFixture;
    LEZCoreModule module;
    const auto z = hex(zone, sizeof(zone));
    const auto a = hex(account, sizeof(account));
    const auto n = hex(npk, sizeof(npk));
    const auto v = hex(vpk, sizeof(vpk));

    assert(!module.isContextReady());
    assert(module.encode_private_receive_code(z, a, n, v) == code);
    const auto decoded = nlohmann::json::parse(module.decode_private_receive_code(z, code));
    assert(decoded["format_version"] == 1);
    assert(decoded["key_suite"] == "regular-ml-kem-768");
    assert(decoded["account_id_hex"] == a);
    assert(decoded["zone_id_hex"] == z);
    assert(decoded["nullifier_public_key"] == n);
    assert(decoded["viewing_public_key"] == v);
    assert(decoded["recipient_fingerprint_hex"] == hex(fingerprint, sizeof(fingerprint)));
    assert(module.encode_private_receive_code(z, std::string(64,'0'), n, v).empty());
    assert(module.encode_private_receive_code(z, a, n, std::string(2368,'f')).empty());
    assert(module.decode_private_receive_code(std::string(64,'3'), code).empty());
    assert(module.decode_private_receive_code(z, std::string(code) + "=").empty());
    auto corrupted = std::string(code);
    corrupted[80] = corrupted[80] == 'A' ? 'B' : 'A';
    assert(module.decode_private_receive_code(z, corrupted).empty());
    const std::string public_code = "tlez1qqqqwpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpcvh65hm";
    assert(!module.decode_receive_code("testnet", public_code).empty());
    assert(module.decode_receive_code("testnet", code).empty());
    assert(module.decode_private_receive_code(z, public_code).empty());
    assert(!module.isContextReady());
    std::cout << "PASS: native Core private encode/inspect, public v0, fail-closed inputs, no module context\n";
}
