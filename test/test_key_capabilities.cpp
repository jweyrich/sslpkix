#include <catch2/catch_test_macros.hpp>

#include "sslpkix/x509/key_capabilities.h"

using namespace sslpkix;

namespace {

constexpr unsigned int value_of(key_capabilities capabilities) {
    return static_cast<unsigned int>(capabilities);
}

} // namespace

TEST_CASE("key_capabilities flags occupy consecutive bits", "[key_capabilities]") {
    STATIC_REQUIRE(value_of(key_capabilities::Unknown) == 0u);
    STATIC_REQUIRE(value_of(key_capabilities::KeyExchange) == 1u << 0);
    STATIC_REQUIRE(value_of(key_capabilities::Signature) == 1u << 1);
    STATIC_REQUIRE(value_of(key_capabilities::Encryption) == 1u << 2);
}

TEST_CASE("key_capabilities queries test only their own flag", "[key_capabilities]") {
    constexpr auto all = key_capabilities::KeyExchange | key_capabilities::Signature | key_capabilities::Encryption;
    STATIC_REQUIRE(value_of(all) == 0x7u);

    STATIC_REQUIRE(can_key_exchange(key_capabilities::KeyExchange));
    STATIC_REQUIRE_FALSE(can_sign(key_capabilities::KeyExchange));
    STATIC_REQUIRE_FALSE(can_encrypt(key_capabilities::KeyExchange));

    STATIC_REQUIRE(can_sign(key_capabilities::Signature));
    STATIC_REQUIRE_FALSE(can_key_exchange(key_capabilities::Signature));
    STATIC_REQUIRE_FALSE(can_encrypt(key_capabilities::Signature));

    STATIC_REQUIRE(can_encrypt(key_capabilities::Encryption));
    STATIC_REQUIRE_FALSE(can_key_exchange(key_capabilities::Encryption));
    STATIC_REQUIRE_FALSE(can_sign(key_capabilities::Encryption));

    STATIC_REQUIRE(can_key_exchange(all));
    STATIC_REQUIRE(can_sign(all));
    STATIC_REQUIRE(can_encrypt(all));

    STATIC_REQUIRE_FALSE(can_key_exchange(key_capabilities::Unknown));
    STATIC_REQUIRE_FALSE(can_sign(key_capabilities::Unknown));
    STATIC_REQUIRE_FALSE(can_encrypt(key_capabilities::Unknown));
}
