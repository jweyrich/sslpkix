#pragma once

#include "sslpkix/exception.h"
#include <memory> // For std::unique_ptr
#include <openssl/evp.h> // For EVP_PKEY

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
    } // key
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
     * @brief Returns true if the key has a public key.
     */
    inline bool has_public_key(const EVP_PKEY* key) noexcept {
        auto ctx = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>(
            EVP_PKEY_CTX_new_from_pkey(NULL, const_cast<EVP_PKEY*>(key), NULL),
            EVP_PKEY_CTX_free
        );
        return ctx && EVP_PKEY_public_check_quick(ctx.get()) == 1;
    }

    /**
     * @brief Returns true if the informed key has a private key.
     */
    inline bool has_private_key(const EVP_PKEY* key) noexcept {
        auto ctx = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>(
            EVP_PKEY_CTX_new_from_pkey(NULL, const_cast<EVP_PKEY*>(key), NULL),
            EVP_PKEY_CTX_free
        );
        return ctx && EVP_PKEY_private_check(ctx.get()) == 1;
    }

} // namespace detail

} // namespace sslpkix