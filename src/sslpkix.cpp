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
#if defined(_WIN32)
#include <NTSecAPI.h>
#endif

namespace sslpkix {

void initialize(void) {
    // No cleanup is registered here. OpenSSL installs its own atexit handler
    // when it first initialises, so OPENSSL_cleanup() runs only after every
    // static object created from then on has been destroyed. The
    // OPENSSL_cleanup man page tells libraries not to call it themselves: the
    // application or another library may still be using OpenSSL, and it
    // cannot be reinitialised afterwards.
    // The default provider loads on first use, so it is not loaded here.
    static std::once_flag once;
    std::call_once(once, [] {
        uint64_t opts = OPENSSL_INIT_ADD_ALL_CIPHERS |
                        OPENSSL_INIT_ADD_ALL_DIGESTS |
                        OPENSSL_INIT_LOAD_CONFIG |
                        OPENSSL_INIT_ENGINE_OPENSSL |
                        OPENSSL_INIT_ENGINE_RDRAND;
        int init_result = OPENSSL_init_crypto(opts, NULL);
        if (init_result != 1) {
            // Throwing leaves the once_flag unset, so a later call retries.
            throw std::runtime_error("Error initializing OpenSSL: " + std::to_string(ERR_get_error()));
        }
    });
}

void seed_prng(void) {
#if defined(_WIN32)
    char buffer[1024];
    // RtlGenRandom is provided by ADVAPI32.DLL on Windows >= XP.
    // Windows's rand_s() internally calls RtlGenRandom.
    // Python's urandom() uses /dev/[u]random on Unix-based systems and CryptGenRandom on Windows systems.
    // Crypto++ uses RtlGenRandom on Windows.
    RtlGenRandom(&buffer, sizeof(buffer));
    RAND_add(buffer, sizeof(buffer), sizeof(buffer));
#elif defined(__linux__)
    // Stick to /dev/urandom on Linux, because /dev/random is blocking :-(
    RAND_load_file("/dev/urandom", 1024);
#else
    RAND_load_file("/dev/random", 1024);
#endif
    int ok = RAND_status();
    if (ok != 1) {
        throw std::runtime_error("Error seeding PRNG: not enough data");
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
