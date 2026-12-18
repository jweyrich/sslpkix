#pragma once

#include "sslpkix/exception.h"
#include <initializer_list>
#include <memory> // For std::unique_ptr
#include <openssl/core_names.h> // For OSSL_PKEY_PARAM_*
#include <openssl/err.h> // For ERR_set_mark, ERR_pop_to_mark
#include <openssl/evp.h> // For EVP_PKEY
#include <openssl/params.h> // For OSSL_PARAM_locate_const

namespace sslpkix {

enum class KeyType {
    UNKNOWN = EVP_PKEY_NONE,
#ifndef OPENSSL_NO_RSA
    RSA = EVP_PKEY_RSA,
#endif
#ifndef OPENSSL_NO_DSA
    DSA = EVP_PKEY_DSA,
#endif
#ifndef OPENSSL_NO_DH
    DH = EVP_PKEY_DH,
#endif
#ifndef OPENSSL_NO_EC
    EC = EVP_PKEY_EC,
#endif
    // Edwards curve forms (signature)
    ED25519 = EVP_PKEY_ED25519,
    ED448 = EVP_PKEY_ED448,
    // Montgomery curve forms (key exchange)
    X25519 = EVP_PKEY_X25519,
    X448 = EVP_PKEY_X448,
};

namespace error {
namespace key {
using BadAllocError = exception::BadAllocError;
using RuntimeError = exception::RuntimeError;
using InvalidArgumentError = exception::InvalidArgumentError;
using LogicError = exception::LogicError;
} // namespace key
} // namespace error

namespace detail {

// Custom deleter for EVP_PKEY
struct EVP_PKEY_Deleter {
    void operator()(EVP_PKEY* ptr) const noexcept {
        if (ptr) {
            // std::cout << "Freeing EVP_PKEY " << ptr << std::endl;
            EVP_PKEY_free(ptr);
        }
    }
};

using handle_type = EVP_PKEY;
using handle_ptr = std::unique_ptr<handle_type, EVP_PKEY_Deleter>;

/**
 * @brief Get the algorithm type object
 * @return int The algorithm type (EVP_PKEY_RSA, EVP_PKEY_EC etc, or EVP_PKEY_NONE if the key is invalid)
 */
inline int get_algorithm_type(EVP_PKEY* pkey) {
    if (!pkey) return EVP_PKEY_NONE; // Zero!
    return EVP_PKEY_get_base_id(pkey);
}

/**
 * @brief Returns true if exporting `selection` from `key` yields one of `names`.
 *
 * It only looks for the components. It does not validate them, so a malformed key still
 * has the parts it carries. The export runs the provider's export function, or the legacy
 * method's for a legacy key, and copies nothing out of the callback. Any error the export
 * raises is popped from the OpenSSL error queue.
 */
inline bool has_key_component(const EVP_PKEY* key, int selection, std::initializer_list<const char*> names) noexcept {
    // An EVP_PKEY with no key material has neither a provider nor a legacy key to export.
    if (!key || EVP_PKEY_get_id(key) == EVP_PKEY_NONE) {
        return false;
    }
    struct Probe {
        std::initializer_list<const char*> names;
        bool found = false;
    } probe{names};
    auto callback = [](const OSSL_PARAM params[], void* arg) -> int {
        auto* probe = static_cast<Probe*>(arg);
        for (const char* name : probe->names) {
            if (OSSL_PARAM_locate_const(params, name) != nullptr) {
                probe->found = true;
                break;
            }
        }
        return 1;
    };
    ERR_set_mark();
    // EVP_PKEY_export does not change the key. It takes a non-const pointer only for the
    // legacy path.
    const int exported = EVP_PKEY_export(const_cast<EVP_PKEY*>(key), selection, callback, &probe);
    ERR_pop_to_mark();
    return exported == 1 && probe.found;
}

/**
 * @brief Returns true if the key has a public part.
 *
 * It looks for the RSA modulus (`n`) or the public key (`pub`) of the other key types. It
 * does not validate the key. Every key type in OpenSSL's own providers uses one of these
 * names. A key type from another provider that names its public key differently is
 * reported as having no public part.
 */
inline bool has_public_key(const EVP_PKEY* key) noexcept {
    return has_key_component(key, EVP_PKEY_PUBLIC_KEY, {OSSL_PKEY_PARAM_RSA_N, OSSL_PKEY_PARAM_PUB_KEY});
}

/**
 * @brief Returns true if the key has a private part.
 *
 * It looks for the RSA private exponent (`d`) or the private key (`priv`) of the other key
 * types. It does not validate the key. Every key type in OpenSSL's own providers uses one
 * of these names. A key type from another provider that names its private key differently
 * is reported as having no private part.
 */
inline bool has_private_key(const EVP_PKEY* key) noexcept {
    // EVP_PKEY_PRIVATE_KEY alone makes the EC export fail. The key pair includes the
    // private part when the key has one.
    return has_key_component(key, EVP_PKEY_KEYPAIR, {OSSL_PKEY_PARAM_RSA_D, OSSL_PKEY_PARAM_PRIV_KEY});
}

} // namespace detail

} // namespace sslpkix