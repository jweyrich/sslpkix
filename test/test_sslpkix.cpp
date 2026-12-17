#include <catch2/catch_test_macros.hpp>

#include "sslpkix/sslpkix.h"

using namespace sslpkix;

namespace {

// Models an application, or another library in the process, that initialises
// OpenSSL before calling sslpkix::initialize(). This registers OpenSSL's own
// atexit cleanup handler before the objects below are constructed, so OpenSSL
// deinitialises itself only after they have been destroyed. It must request
// an option: OPENSSL_init_crypto(0, ...) returns early without registering it.
const bool g_openssl_initialised = OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CRYPTO_STRINGS, nullptr) == 1;

// Constructed during static initialisation, which runs before main() and so
// before test_runner.cpp calls sslpkix::initialize(). Objects with static
// storage are destroyed after the atexit handlers registered later, so these
// are freed after anything that initialize() registers with atexit. If
// initialize() tears OpenSSL down at exit, freeing them crashes the process.
PrivateKey g_early_key;
Certificate g_early_cert;

} // namespace

TEST_CASE("initialize can be called more than once", "[sslpkix][initialize]") {
    REQUIRE_NOTHROW(initialize());
    REQUIRE_NOTHROW(initialize());

    // OpenSSL is still usable after the repeated calls.
    PrivateKey key(factory::generate_key_rsa(512), ResourceOwnership::Transfer);
    REQUIRE(key.has_handle());
}

TEST_CASE("Objects created before initialize are destroyed safely at exit", "[sslpkix][initialize]") {
    // The real check happens at process exit, when the key and certificate
    // generated here are freed by the destructors of the static objects.
    REQUIRE(g_openssl_initialised);
    g_early_key = PrivateKey(factory::generate_key_rsa(512), ResourceOwnership::Transfer);
    g_early_cert.set_version(Certificate::Version::v3);
    g_early_cert.set_pubkey(g_early_key);
    REQUIRE_NOTHROW(g_early_cert.sign(g_early_key));
}
