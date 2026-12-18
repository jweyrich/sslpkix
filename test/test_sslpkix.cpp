#include <catch2/catch_test_macros.hpp>

#include "sslpkix/sslpkix.h"

#include <openssl/objects.h>
#include <openssl/x509v3.h>

#include <optional>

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
std::optional<PrivateKey> g_early_key;
Certificate g_early_cert;

} // namespace

TEST_CASE("initialize can be called more than once", "[sslpkix][initialize]") {
    REQUIRE_NOTHROW(initialize());
    REQUIRE_NOTHROW(initialize());

    // OpenSSL is still usable after the repeated calls.
    auto key = PrivateKey::generate_rsa(512);
    REQUIRE(key.has_handle());
}

TEST_CASE("Objects created before initialize are destroyed safely at exit", "[sslpkix][initialize]") {
    // The real check happens at process exit, when the key and certificate
    // generated here are freed by the destructors of the static objects.
    REQUIRE(g_openssl_initialised);
    g_early_key = PrivateKey::generate_rsa(512);
    g_early_cert.set_version(Certificate::Version::v3);
    g_early_cert.set_pubkey(*g_early_key);
    REQUIRE_NOTHROW(g_early_cert.sign(*g_early_key));
}

TEST_CASE("seed_prng still succeeds after its deprecation", "[sslpkix][seed_prng]") {
    // seed_prng is deprecated, but code that still calls it must keep working.
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#else
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
    REQUIRE_NOTHROW(seed_prng());
#if defined(_MSC_VER)
#pragma warning(pop)
#else
#pragma GCC diagnostic pop
#endif
}

// OpenSSL keeps every object that OBJ_create adds until the process exits, so
// each test below uses OIDs and names that no other test registers.
TEST_CASE("add_custom_object adds no extension alias by default", "[sslpkix][add_custom_object]") {
    int nid = add_custom_object("1.3.6.1.4.1.55555.24.1", "sslpkixTestNoAlias", "SSLPKIX Test No Alias");
    REQUIRE(nid != NID_undef);
    REQUIRE(OBJ_sn2nid("sslpkixTestNoAlias") == nid);
    REQUIRE(OBJ_ln2nid("SSLPKIX Test No Alias") == nid);
    REQUIRE(X509V3_EXT_get_nid(nid) == nullptr);
}

TEST_CASE("add_custom_object adds the requested extension alias", "[sslpkix][add_custom_object]") {
    int nid = add_custom_object("1.3.6.1.4.1.55555.24.2", "sslpkixTestAlias", "SSLPKIX Test Alias", NID_netscape_comment);
    REQUIRE(nid != NID_undef);
    const X509V3_EXT_METHOD* method = X509V3_EXT_get_nid(nid);
    REQUIRE(method != nullptr);
    REQUIRE(method->ext_nid == nid);
}

TEST_CASE("add_custom_object rejects null and empty arguments", "[sslpkix][add_custom_object]") {
    using exception::InvalidArgumentError;
    const char* oid = "1.3.6.1.4.1.55555.24.3";
    const char* sn = "sslpkixTestInvalid";
    const char* ln = "SSLPKIX Test Invalid";

    REQUIRE_THROWS_AS(add_custom_object(nullptr, sn, ln), InvalidArgumentError);
    REQUIRE_THROWS_AS(add_custom_object(oid, nullptr, ln), InvalidArgumentError);
    REQUIRE_THROWS_AS(add_custom_object(oid, sn, nullptr), InvalidArgumentError);
    REQUIRE_THROWS_AS(add_custom_object("", sn, ln), InvalidArgumentError);
    REQUIRE_THROWS_AS(add_custom_object(oid, "", ln), InvalidArgumentError);
    REQUIRE_THROWS_AS(add_custom_object(oid, sn, ""), InvalidArgumentError);

    // Nothing was registered.
    REQUIRE(OBJ_txt2nid(oid) == NID_undef);
    REQUIRE(OBJ_sn2nid(sn) == NID_undef);
    REQUIRE(OBJ_ln2nid(ln) == NID_undef);
}

TEST_CASE("add_custom_object rejects an alias that is not an extension", "[sslpkix][add_custom_object]") {
    using exception::InvalidArgumentError;
    const char* oid = "1.3.6.1.4.1.55555.24.4";
    const char* sn = "sslpkixTestBadAlias";
    const char* ln = "SSLPKIX Test Bad Alias";

    // commonName is a name attribute, not an extension OpenSSL can handle.
    REQUIRE_THROWS_AS(add_custom_object(oid, sn, ln, NID_commonName), InvalidArgumentError);
    REQUIRE_THROWS_AS(add_custom_object(oid, sn, ln, -1), InvalidArgumentError);

    // The alias is checked before the object is created.
    REQUIRE(OBJ_txt2nid(oid) == NID_undef);
    REQUIRE(OBJ_sn2nid(sn) == NID_undef);
}

TEST_CASE("add_custom_object reports OpenSSL's reason when it cannot create the object", "[sslpkix][add_custom_object]") {
    using exception::RuntimeError;

    // A name that is already registered.
    try {
        add_custom_object("1.3.6.1.4.1.55555.24.5", SN_commonName, "SSLPKIX Test Duplicate");
        FAIL("add_custom_object accepted a short name that is already registered");
    } catch (const RuntimeError& e) {
        REQUIRE_FALSE(e.reason().empty());
        REQUIRE_FALSE(e.errors().empty());
    }

    // An OID that is not in dotted numeric form.
    REQUIRE_THROWS_AS(add_custom_object("not-an-oid", "sslpkixTestBadOid", "SSLPKIX Test Bad Oid"), RuntimeError);
}
