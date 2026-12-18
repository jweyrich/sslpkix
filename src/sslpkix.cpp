#include "sslpkix/sslpkix.h"
#include "sslpkix/exception.h"
#include <cstdint>
#include <iostream>
#include <mutex>
#include <string>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/rand.h>
#include <openssl/opensslv.h>
#include <openssl/x509v3.h>

namespace sslpkix {

void initialize(void) {
    // No cleanup is registered here. OpenSSL installs its own atexit handler
    // when it first initialises, so OPENSSL_cleanup() runs only after every
    // static object created from then on has been destroyed. The
    // OPENSSL_cleanup man page tells libraries not to call it themselves: the
    // application or another library may still be using OpenSSL, and it
    // cannot be reinitialised afterwards.
    // The default provider loads on first use, so it is not loaded here.
    // No OPENSSL_INIT_ENGINE_* flag is passed: the ENGINE API is deprecated
    // since OpenSSL 3.0, and OpenSSL 4 removed it along with those flags.
    static std::once_flag once;
    std::call_once(once, [] {
        uint64_t opts = OPENSSL_INIT_ADD_ALL_CIPHERS |
                        OPENSSL_INIT_ADD_ALL_DIGESTS |
                        OPENSSL_INIT_LOAD_CONFIG;
        int init_result = OPENSSL_init_crypto(opts, NULL);
        if (init_result != 1) {
            // Throwing leaves the once_flag unset, so a later call retries.
            throw std::runtime_error("Error initializing OpenSSL: " + std::to_string(ERR_get_error()));
        }
    });
}

void seed_prng(void) {
    // OpenSSL seeds its random generators itself, from the operating system,
    // the first time they are used. RAND_status() triggers that seeding if it
    // has not happened yet, and reports whether it succeeded.
    ERR_clear_error();
    if (RAND_status() != 1) {
        throw exception::RuntimeError("Error seeding PRNG: OpenSSL's random generator is not seeded");
    }
}

int add_custom_object(const char* oid, const char* sn, const char* ln, int alias_nid) {
    using exception::InvalidArgumentError;
    using exception::RuntimeError;

    // OBJ_create accepts a null OID or name, and then registers an object
    // without it, so check the arguments here.
    if (oid == nullptr || *oid == '\0') {
        throw InvalidArgumentError("add_custom_object: the OID is null or empty");
    }
    if (sn == nullptr || *sn == '\0') {
        throw InvalidArgumentError("add_custom_object: the short name is null or empty");
    }
    if (ln == nullptr || *ln == '\0') {
        throw InvalidArgumentError("add_custom_object: the long name is null or empty");
    }

    ERR_clear_error();

    // Check the alias before creating the object, because OpenSSL cannot
    // remove an object once it is registered.
    if (alias_nid != NID_undef && X509V3_EXT_get_nid(alias_nid) == nullptr) {
        throw InvalidArgumentError("add_custom_object: NID " + std::to_string(alias_nid) + " is not an extension OpenSSL handles");
    }

    int nid = OBJ_create(oid, sn, ln);
    if (nid == NID_undef) {
        throw RuntimeError("Error creating object: " + std::string(oid) + ", " + std::string(sn) + ", " + std::string(ln));
    }
    if (alias_nid != NID_undef && X509V3_EXT_add_alias(nid, alias_nid) != 1) {
        throw RuntimeError("Error adding NID " + std::to_string(alias_nid) + " as an extension alias of object " + std::string(oid));
    }
    return nid;
}

} // namespace sslpkix
