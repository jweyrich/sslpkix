#include <catch2/catch_test_macros.hpp>

#include "sslpkix/x509/digest.h"

#include <openssl/evp.h>

#include <stdexcept>

using namespace sslpkix;

namespace {

// The value that code built against a different OpenSSL configuration may
// pass for an algorithm.
Digest::type_e as_type(int value) {
    return static_cast<Digest::type_e>(value);
}

} // namespace

TEST_CASE("Digest::type_e values do not depend on the OpenSSL configuration", "[digest]") {
    STATIC_REQUIRE(Digest::TYPE_NULL == 0);
#ifndef OPENSSL_NO_MD2
    STATIC_REQUIRE(Digest::TYPE_MD2 == 1);
#endif
#ifndef OPENSSL_NO_MD4
    STATIC_REQUIRE(Digest::TYPE_MD4 == 2);
#endif
#ifndef OPENSSL_NO_MD5
    STATIC_REQUIRE(Digest::TYPE_MD5 == 3);
    STATIC_REQUIRE(Digest::TYPE_MD5_SHA1 == 4);
#endif
#ifndef OPENSSL_NO_BLAKE2
    STATIC_REQUIRE(Digest::TYPE_BLAKE2B512 == 5);
    STATIC_REQUIRE(Digest::TYPE_BLAKE2S256 == 6);
#endif
    STATIC_REQUIRE(Digest::TYPE_SHA1 == 7);
    STATIC_REQUIRE(Digest::TYPE_SHA224 == 8);
    STATIC_REQUIRE(Digest::TYPE_SHA256 == 9);
    STATIC_REQUIRE(Digest::TYPE_SHA384 == 10);
    STATIC_REQUIRE(Digest::TYPE_SHA512 == 11);
    STATIC_REQUIRE(Digest::TYPE_SHA512_224 == 12);
    STATIC_REQUIRE(Digest::TYPE_SHA512_256 == 13);
    STATIC_REQUIRE(Digest::TYPE_SHA3_224 == 14);
    STATIC_REQUIRE(Digest::TYPE_SHA3_256 == 15);
    STATIC_REQUIRE(Digest::TYPE_SHA3_384 == 16);
    STATIC_REQUIRE(Digest::TYPE_SHA3_512 == 17);
    STATIC_REQUIRE(Digest::TYPE_SHAKE128 == 18);
    STATIC_REQUIRE(Digest::TYPE_SHAKE256 == 19);
#ifndef OPENSSL_NO_MDC2
    STATIC_REQUIRE(Digest::TYPE_MDC2 == 20);
#endif
#ifndef OPENSSL_NO_RMD160
    STATIC_REQUIRE(Digest::TYPE_RIPEMD160 == 21);
#endif
#ifndef OPENSSL_NO_WHIRLPOOL
    STATIC_REQUIRE(Digest::TYPE_WHIRLPOOL == 22);
#endif
#ifndef OPENSSL_NO_SM3
    STATIC_REQUIRE(Digest::TYPE_SM3 == 23);
#endif
}

TEST_CASE("Digest::handle maps each fixed value to its algorithm", "[digest]") {
    CHECK(Digest::handle(as_type(0)) == EVP_md_null());
    CHECK(Digest::handle(as_type(7)) == EVP_sha1());
    CHECK(Digest::handle(as_type(8)) == EVP_sha224());
    CHECK(Digest::handle(as_type(9)) == EVP_sha256());
    CHECK(Digest::handle(as_type(10)) == EVP_sha384());
    CHECK(Digest::handle(as_type(11)) == EVP_sha512());
    CHECK(Digest::handle(as_type(12)) == EVP_sha512_224());
    CHECK(Digest::handle(as_type(13)) == EVP_sha512_256());
    CHECK(Digest::handle(as_type(14)) == EVP_sha3_224());
    CHECK(Digest::handle(as_type(15)) == EVP_sha3_256());
    CHECK(Digest::handle(as_type(16)) == EVP_sha3_384());
    CHECK(Digest::handle(as_type(17)) == EVP_sha3_512());
    CHECK(Digest::handle(as_type(18)) == EVP_shake128());
    CHECK(Digest::handle(as_type(19)) == EVP_shake256());
}

TEST_CASE("Digest::handle rejects the value of an algorithm this OpenSSL leaves out", "[digest]") {
    // Code built against an OpenSSL with these algorithms may pass their
    // values. This build must reject them, not pick another algorithm.
#ifdef OPENSSL_NO_MD2
    CHECK_THROWS_AS(Digest::handle(as_type(1)), std::invalid_argument);
#endif
#ifdef OPENSSL_NO_MD4
    CHECK_THROWS_AS(Digest::handle(as_type(2)), std::invalid_argument);
#endif
#ifdef OPENSSL_NO_MDC2
    CHECK_THROWS_AS(Digest::handle(as_type(20)), std::invalid_argument);
#endif
#ifdef OPENSSL_NO_SM3
    CHECK_THROWS_AS(Digest::handle(as_type(23)), std::invalid_argument);
#endif
    CHECK_THROWS_AS(Digest::handle(as_type(24)), std::invalid_argument);
}
