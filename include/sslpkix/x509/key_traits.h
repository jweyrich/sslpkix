#pragma once

#include "sslpkix/x509/key_capabilities.h"
#include "sslpkix/x509/key_details.h"
#include <openssl/core_names.h> // For OSSL parameter names
#include <openssl/evp.h> // For EVP_PKEY
#include <openssl/param_build.h> // For OSSL_PARAM_BLD
#include <optional> // For std::optional
#include <string> // For std::string
#include <variant> // For std::variant

namespace sslpkix {

namespace detail {

    // Generate a key of the named type. Use PrivateKey::generate_* instead: these return a bare handle.
    // Throws `error::key::InvalidArgumentError` if `key_type` is null, and `error::key::RuntimeError` on failure.
    handle_ptr generate_key_ex(const char* key_type, const OSSL_PARAM* params = nullptr);

    // Generate a key for algorithms whose key manager needs domain parameters first (e.g. DSA).
    // `paramgen_params` configure the parameter generation step. The key is then generated from the
    // resulting domain parameters.
    handle_ptr generate_key_with_paramgen(const char* key_type, const OSSL_PARAM* paramgen_params = nullptr);
}

namespace traits {

    // Base template for key type traits (specializations will be provided)
    template<typename KeyType>
    struct key_type_traits {
        static_assert(std::is_same_v<KeyType, void>, "Key type not supported");
    };

    // SFINAE helper to check if a key type is supported
    template<typename T, typename = void>
    struct is_key_type_supported : std::false_type {};

    template<typename T>
    struct is_key_type_supported<T, std::void_t<decltype(key_type_traits<T>::evp_pkey_type)>>
        : std::true_type {};

    template<typename T>
    constexpr bool is_key_type_supported_v = is_key_type_supported<T>::value;

    using ossl_param_ptr = std::unique_ptr<OSSL_PARAM, decltype(&OSSL_PARAM_free)>;

    ossl_param_ptr build_key_params(OSSL_PARAM_BLD* builder);

    // enum class key_usage {
    //     DigitalSignature = 1,
    //     NonRepudiation = 2,
    //     KeyEncipherment = 3,
    //     DataEncipherment = 4,
    //     KeyAgreement = 5,
    // };

    #ifndef OPENSSL_NO_RSA
    struct RSA {
        static inline detail::handle_ptr generate_key(int bits) {
            const OSSL_PARAM params[] = {
                OSSL_PARAM_int(OSSL_PKEY_PARAM_RSA_BITS, &bits),
                OSSL_PARAM_END
            };

            return detail::generate_key_ex("RSA", params);
        }

        static ossl_param_ptr extract_pubkey_params(EVP_PKEY* pkey, OSSL_PARAM_BLD* params_builder) {
            // RSA parameters (n, e) and public key
            struct RSAParams {
                BIGNUM* n = nullptr;
                BIGNUM* e = nullptr;
                ~RSAParams() {
                    BN_free(n);
                    BN_free(e);
                }
            } rsa_params;

            // Get all RSA parameters including public key (n, e)
            if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &rsa_params.n) ||
                !EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &rsa_params.e))
            {
                throw error::key::RuntimeError("Failed on EVP_PKEY_get_bn_param");
            }

            // Push parameters in correct order
            if (!OSSL_PARAM_BLD_push_BN(params_builder, OSSL_PKEY_PARAM_RSA_N, rsa_params.n) ||
                !OSSL_PARAM_BLD_push_BN(params_builder, OSSL_PKEY_PARAM_RSA_E, rsa_params.e))
            {
                throw error::key::RuntimeError("Failed on OSSL_PARAM_BLD_push_*");
            }

            return build_key_params(params_builder);
        }
    };

    // RSA key traits specialization
    template<>
    struct key_type_traits<traits::RSA> {
        static constexpr KeyType key_type = KeyType::RSA;
        static constexpr int evp_pkey_type = EVP_PKEY_RSA;
        static constexpr bool can_select_digest = true;
        // NOTE: RSA keys can be used for both signatures and encryption
        static constexpr key_capabilities capabilities = key_capabilities::Signature | key_capabilities::Encryption;
        static constexpr auto generate_func = traits::RSA::generate_key;
        static constexpr auto extract_pubkey_params_func = traits::RSA::extract_pubkey_params;
    };
    #endif

    #ifndef OPENSSL_NO_DSA
    struct DSA {
        static inline detail::handle_ptr generate_key(int pbits, int qbits) {
            OSSL_PARAM params[] = {
                OSSL_PARAM_int(OSSL_PKEY_PARAM_FFC_PBITS, &pbits),
                OSSL_PARAM_int(OSSL_PKEY_PARAM_FFC_QBITS, &qbits),
                OSSL_PARAM_END
            };
            // The DSA key manager cannot generate p, q and g during keygen, so generate the
            // domain parameters first.
            return detail::generate_key_with_paramgen("DSA", params);
        }

        static ossl_param_ptr extract_pubkey_params(EVP_PKEY* pkey, OSSL_PARAM_BLD* params_builder) {
            // DSA parameters (p, q, g) and public key (y)
            struct DSAParams {
                BIGNUM* p = nullptr;
                BIGNUM* q = nullptr;
                BIGNUM* g = nullptr;
                BIGNUM* pub_key = nullptr;
                ~DSAParams() {
                    BN_free(p);
                    BN_free(q);
                    BN_free(g);
                    BN_free(pub_key);
                }
            } dsa_params;

            // Get all DSA parameters including public key (y)
            if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_FFC_P, &dsa_params.p) ||
                !EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_FFC_Q, &dsa_params.q) ||
                !EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_FFC_G, &dsa_params.g) ||
                !EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, &dsa_params.pub_key))
            {
                throw error::key::RuntimeError("Failed on EVP_PKEY_get_bn_param for DSA parameters");
            }

            // Push parameters in correct order
            if (!OSSL_PARAM_BLD_push_BN(params_builder, OSSL_PKEY_PARAM_FFC_P, dsa_params.p) ||
                !OSSL_PARAM_BLD_push_BN(params_builder, OSSL_PKEY_PARAM_FFC_Q, dsa_params.q) ||
                !OSSL_PARAM_BLD_push_BN(params_builder, OSSL_PKEY_PARAM_FFC_G, dsa_params.g) ||
                !OSSL_PARAM_BLD_push_BN(params_builder, OSSL_PKEY_PARAM_PUB_KEY, dsa_params.pub_key))
            {
                throw error::key::RuntimeError("Failed on OSSL_PARAM_BLD_push_* for DSA parameters");
            }

            return build_key_params(params_builder);
        }
    };

    // DSA key traits specialization
    template<>
    struct key_type_traits<traits::DSA> {
        static constexpr KeyType key_type = KeyType::DSA;
        static constexpr int evp_pkey_type = EVP_PKEY_DSA;
        static constexpr bool can_select_digest = true;
        // NOTE: DSA keys are primarily used for digital signatures
        static constexpr key_capabilities capabilities = key_capabilities::Signature;
        static constexpr auto generate_func = traits::DSA::generate_key;
        static constexpr auto extract_pubkey_params_func = traits::DSA::extract_pubkey_params;
    };
    #endif

    #ifndef OPENSSL_NO_DH
    struct DH {
        enum class KeyGroup {
            // FFDHE groups are defined in RFC 7919
            FFDHE_2048 = NID_ffdhe2048,
            FFDHE_3072 = NID_ffdhe3072,
            FFDHE_4096 = NID_ffdhe4096,
            FFDHE_6144 = NID_ffdhe6144,
            FFDHE_8192 = NID_ffdhe8192,
            // MODP groups are defined in RFC 3526
            MODP_1536 = NID_modp_1536,
            MODP_2048 = NID_modp_2048,
            MODP_3072 = NID_modp_3072,
            MODP_4096 = NID_modp_4096,
            MODP_6144 = NID_modp_6144,
            MODP_8192 = NID_modp_8192,
        };

        static inline detail::handle_ptr generate_key(KeyGroup group) {
            const char* group_name = OBJ_nid2sn(static_cast<int>(group));
            OSSL_PARAM params[] = {
                OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, const_cast<char*>(group_name), 0),
                OSSL_PARAM_END
            };
            return detail::generate_key_ex("DH", params);
        }

        static ossl_param_ptr extract_pubkey_params(EVP_PKEY* pkey, OSSL_PARAM_BLD* params_builder) {
            // DH parameters (p, g) and public key (pub_key)
            struct DHParams {
                BIGNUM* p = nullptr;
                BIGNUM* g = nullptr;
                BIGNUM* pub_key = nullptr;
                ~DHParams() {
                    BN_free(p);
                    BN_free(g);
                    BN_free(pub_key);
                }
            } dh_params;

            // Get all DH parameters including public key
            if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_FFC_P, &dh_params.p) ||
                !EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_FFC_G, &dh_params.g) ||
                !EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, &dh_params.pub_key))
            {
                throw error::key::RuntimeError("Failed on EVP_PKEY_get_bn_param for DH parameters");
            }

            // Push parameters in correct order
            if (!OSSL_PARAM_BLD_push_BN(params_builder, OSSL_PKEY_PARAM_FFC_P, dh_params.p) ||
                !OSSL_PARAM_BLD_push_BN(params_builder, OSSL_PKEY_PARAM_FFC_G, dh_params.g) ||
                !OSSL_PARAM_BLD_push_BN(params_builder, OSSL_PKEY_PARAM_PUB_KEY, dh_params.pub_key))
            {
                throw error::key::RuntimeError("Failed on OSSL_PARAM_BLD_push_* for DH parameters");
            }

            return build_key_params(params_builder);
        }
    };

    // DH key traits specialization
    template<>
    struct key_type_traits<traits::DH> {
        static constexpr KeyType key_type = KeyType::DH;
        static constexpr int evp_pkey_type = EVP_PKEY_DH;
        // NOTE: DH keys do not support digest selection
        static constexpr bool can_select_digest = false;
        static constexpr key_capabilities capabilities = key_capabilities::KeyExchange;
        static constexpr auto generate_func = traits::DH::generate_key;
        static constexpr auto extract_pubkey_params_func = traits::DH::extract_pubkey_params;
    };
    #endif

    #ifndef OPENSSL_NO_EC
    struct EC {
        enum class KeyGroup {
            P256 = NID_X9_62_prime256v1,
            P384 = NID_secp384r1,
            P521 = NID_secp521r1,
            BRAINPOOL_P256_R1 = NID_brainpoolP256r1,
            BRAINPOOL_P384_R1 = NID_brainpoolP384r1,
            BRAINPOOL_P512_R1 = NID_brainpoolP512r1,
        };

        static inline detail::handle_ptr generate_key(KeyGroup group) {
            const char* group_name = OBJ_nid2sn(static_cast<int>(group));
            OSSL_PARAM params[] = {
                OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, const_cast<char*>(group_name), 0),
                OSSL_PARAM_END
            };
            return detail::generate_key_ex("EC", params);
        }

        static ossl_param_ptr extract_pubkey_params(EVP_PKEY* pkey, OSSL_PARAM_BLD* params_builder) {
            // Extract curve name
            char curve_name[80];
            size_t curve_len = 0;
            if (EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME, curve_name, sizeof(curve_name), &curve_len) != 1) {
                throw error::key::RuntimeError("Failed on EVP_PKEY_get_utf8_string_param");
            }

            // Get public key
            size_t pubkey_len = 0;
            if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0, &pubkey_len) != 1) {
                throw error::key::RuntimeError("Failed on EVP_PKEY_get_octet_string_param (size)");
            }

            std::vector<unsigned char> pubkey(pubkey_len);
            if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, pubkey.data(), pubkey_len, nullptr) != 1) {
                throw error::key::RuntimeError("Failed on EVP_PKEY_get_octet_string_param (data)");
            }

            if (!OSSL_PARAM_BLD_push_utf8_string(params_builder, OSSL_PKEY_PARAM_GROUP_NAME, curve_name, curve_len) ||
                !OSSL_PARAM_BLD_push_octet_string(params_builder, OSSL_PKEY_PARAM_PUB_KEY, pubkey.data(), pubkey_len))
            {
                throw error::key::RuntimeError("Failed on OSSL_PARAM_BLD_push_*");
            }

            return build_key_params(params_builder);
        }
    };

    // EC key traits specialization
    template<>
    struct key_type_traits<traits::EC> {
        static constexpr KeyType key_type = KeyType::EC;
        static constexpr int evp_pkey_type = EVP_PKEY_EC;
        static constexpr bool can_select_digest = false;
        // NOTE: EC keys can be used for both signatures and key exchange, but the specific
        // capabilities depend on the curve and the context in which they are used.
        // For example, P-256 can be used for ECDH key exchange, while P-384 and P-521 are often used for digital signatures.
        static constexpr key_capabilities capabilities = key_capabilities::KeyExchange | key_capabilities::Signature;
        static constexpr auto generate_func = traits::EC::generate_key;
        static constexpr auto extract_pubkey_params_func = traits::EC::extract_pubkey_params;
    };
    #endif

    struct ED {
        // Edwards curves
        enum class KeyGroup {
            ED25519 = NID_ED25519,
            ED448 = NID_ED448,
        };

        static inline detail::handle_ptr generate_key(KeyGroup type) {
            const char* key_type_name = OBJ_nid2sn(static_cast<int>(type));
            return detail::generate_key_ex(key_type_name);
        }

        static ossl_param_ptr extract_pubkey_params(EVP_PKEY* pkey, OSSL_PARAM_BLD* params_builder) {
            size_t pubkey_len = 0;
            if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0, &pubkey_len) != 1) {
                throw error::key::RuntimeError("Failed on EVP_PKEY_get_octet_string_param (size)");
            }

            std::vector<unsigned char> pubkey(pubkey_len);
            if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, pubkey.data(), pubkey_len, nullptr) != 1) {
                throw error::key::RuntimeError("Failed on EVP_PKEY_get_octet_string_param (data)");
            }

            if (!OSSL_PARAM_BLD_push_octet_string(params_builder, OSSL_PKEY_PARAM_PUB_KEY, pubkey.data(), pubkey_len)) {
                throw error::key::RuntimeError("Failed on OSSL_PARAM_BLD_push_*");
            }

            return build_key_params(params_builder);
        }
    };

    // ED key traits specialization
    template<>
    struct key_type_traits<traits::ED> {
        static constexpr KeyType key_type = KeyType::ED25519;
        static constexpr int evp_pkey_type = EVP_PKEY_ED25519;
        // NOTE: ED keys do not support digest selection
        static constexpr bool can_select_digest = false;
        // NOTE: ED keys are primarily used for digital signatures (except X25519 and X448)
        static constexpr key_capabilities capabilities = key_capabilities::Signature;
        static constexpr auto generate_func = traits::ED::generate_key;
        static constexpr auto extract_pubkey_params_func = traits::ED::extract_pubkey_params;
    };

    struct X25519 {
        static inline detail::handle_ptr generate_key() {
            return detail::generate_key_ex("X25519");
        }

        static ossl_param_ptr extract_pubkey_params(EVP_PKEY* pkey, OSSL_PARAM_BLD* params_builder) {
            return traits::ED::extract_pubkey_params(pkey, params_builder);
        }
    };

    // X25519 key traits specialization
    template<>
    struct key_type_traits<traits::X25519> {
        static constexpr KeyType key_type = KeyType::X25519;
        static constexpr int evp_pkey_type = EVP_PKEY_X25519;
        // NOTE: X25519 keys do not support digest selection
        static constexpr bool can_select_digest = false;
        // NOTE: X25519 keys are primarily used for key exchange
        static constexpr key_capabilities capabilities = key_capabilities::KeyExchange;
        static constexpr auto generate_func = traits::X25519::generate_key;
        static constexpr auto extract_pubkey_params_func = traits::X25519::extract_pubkey_params;
    };

    struct X448 {
        static inline detail::handle_ptr generate_key() {
            return detail::generate_key_ex("X448");
        }

        static ossl_param_ptr extract_pubkey_params(EVP_PKEY* pkey, OSSL_PARAM_BLD* params_builder) {
            return traits::ED::extract_pubkey_params(pkey, params_builder);
        }
    };

    // X448 key traits specialization
    template<>
    struct key_type_traits<traits::X448> {
        static constexpr KeyType key_type = KeyType::X448;
        static constexpr int evp_pkey_type = EVP_PKEY_X448;
        // NOTE: X448 keys do not support digest selection
        static constexpr bool can_select_digest = false;
        // NOTE: X448 keys are primarily used for key exchange
        static constexpr key_capabilities capabilities = key_capabilities::KeyExchange;
        static constexpr auto generate_func = traits::X448::generate_key;
        static constexpr auto extract_pubkey_params_func = traits::X448::extract_pubkey_params;
    };

    // Function to extract public key parameters from a key based on a type
    template<typename KeyType, typename... Args,
        std::enable_if_t<
            std::is_invocable_v<
                decltype(key_type_traits<KeyType>::extract_pubkey_params_func), Args...
            >, int
        > = 0>
    inline ossl_param_ptr extract_pubkey_parameters(Args&&... args) {
        static_assert(is_key_type_supported_v<KeyType>, "Key type not supported");
        return key_type_traits<KeyType>::extract_pubkey_params_func(std::forward<Args>(args)...);
    }

    // Function to extract public key parameters from a key based on a type name
    ossl_param_ptr extract_pubkey_parameters(const char *key_type_name, EVP_PKEY* pkey, OSSL_PARAM_BLD* params_builder);

    // Variant type to hold different key traits
    using key_traits_variant = std::variant<
        key_type_traits<traits::RSA>,
        key_type_traits<traits::DSA>,
        key_type_traits<traits::DH>,
        key_type_traits<traits::EC>,
        key_type_traits<traits::ED>,
        key_type_traits<traits::X25519>,
        key_type_traits<traits::X448>
    >;

    // Look up the traits for a key type name (e.g. "RSA", "ED25519").
    // Returns std::nullopt if the name is null or not supported.
    std::optional<key_traits_variant> lookup_key_traits(const char* key_type_name);

    // Look up the traits for a key type name and invoke the visitor with them.
    // The visitor must accept any key_type_traits<T> (e.g. a generic lambda).
    // Throws InvalidArgumentError if the name is null or not supported.
    template<typename Visitor>
    decltype(auto) dispatch_key_traits(const char* key_type_name, Visitor&& visitor) {
        if (!key_type_name) {
            throw error::key::InvalidArgumentError("Invalid key type name");
        }

        auto key_traits = lookup_key_traits(key_type_name);
        if (!key_traits) {
            throw error::key::InvalidArgumentError("Unknown key type: " + std::string(key_type_name));
        }

        return std::visit(std::forward<Visitor>(visitor), *key_traits);
    }

} // namespace traits

} // namespace sslpkix