#include "sslpkix/x509/key.h"
#include "sslpkix/x509/key_factory.h"
#include "sslpkix/x509/key_traits.h"
#include <unordered_map>
#include <string_view>

namespace sslpkix {

using param_builder_ptr = std::unique_ptr<OSSL_PARAM_BLD, decltype(&OSSL_PARAM_BLD_free)>;
using ossl_param_ptr = std::unique_ptr<OSSL_PARAM, decltype(&OSSL_PARAM_free)>;
using evp_pkey_ctx_ptr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

int Key::static_key_counter = 0;

namespace traits {

ossl_param_ptr build_key_params(OSSL_PARAM_BLD* builder) {
    auto params = OSSL_PARAM_BLD_to_param(builder);
    if (!params) {
        throw error::key::RuntimeError("Failed on OSSL_PARAM_BLD_to_param");
    }
    return ossl_param_ptr(params, OSSL_PARAM_free);
}

std::optional<key_traits_variant> lookup_key_traits(const char* key_type_name) {
    if (!key_type_name) {
        return std::nullopt;
    }

    static const std::unordered_map<std::string_view, key_traits_variant> trait_map = {
        {"RSA", key_type_traits<RSA>{}},
        {"DSA", key_type_traits<DSA>{}},
        {"DH", key_type_traits<DH>{}},
        {"EC", key_type_traits<EC>{}},
        {"ED25519", key_type_traits<ED>{}},
        {"ED448", key_type_traits<ED>{}},
        {"X25519", key_type_traits<X25519>{}},
        {"X448", key_type_traits<X448>{}},
    };

    auto it = trait_map.find(key_type_name);
    return it != trait_map.end() ? std::make_optional(it->second) : std::nullopt;
}

ossl_param_ptr extract_pubkey_parameters(const char *key_type_name, EVP_PKEY* pkey, OSSL_PARAM_BLD* params_builder) {
    if (!key_type_name || !pkey || !params_builder) {
        throw error::key::InvalidArgumentError("Invalid arguments for extracting public key parameters");
    }

    ossl_param_ptr params = dispatch_key_traits(key_type_name, [pkey, params_builder](const auto& key_traits) -> ossl_param_ptr {
        return key_traits.extract_pubkey_params_func(pkey, params_builder);
    });

    if (!params) {
        throw error::key::RuntimeError("Failed to extract public key parameters for key type: " + std::string(key_type_name));
    }

    return params;
}

} // namespace traits

// TODO(jweyrich): Move to a KeyExtractor class that supports specialized extraction of public keys
std::unique_ptr<Key> Key::pubkey() const {
    if (!_handle) {
        return nullptr;
    }

    const char* key_type_name = EVP_PKEY_get0_type_name(_handle.get());
    if (!key_type_name) {
        throw error::key::RuntimeError("Failed on EVP_PKEY_get0_type_name");
    }

    // Build provider-native BN parameters directly:
    param_builder_ptr params_builder(OSSL_PARAM_BLD_new(), OSSL_PARAM_BLD_free);
    if (!params_builder) {
        throw error::key::RuntimeError("Failed on OSSL_PARAM_BLD_new");
    }

    auto params = traits::extract_pubkey_parameters(key_type_name, _handle.get(), params_builder.get());
    if (!params) {
        throw error::key::RuntimeError("Failed to extract public key parameters for key type: " + std::string(key_type_name));
    }

    evp_pkey_ctx_ptr ctx(EVP_PKEY_CTX_new_from_name(nullptr, key_type_name, nullptr), EVP_PKEY_CTX_free);
    if (!ctx) {
        throw error::key::RuntimeError("Failed on EVP_PKEY_CTX_new_from_name");
    }

    if (EVP_PKEY_fromdata_init(ctx.get()) != 1) {
        throw error::key::RuntimeError("Failed on EVP_PKEY_fromdata_init");
    }

    EVP_PKEY* new_pub_key = nullptr;

    if (EVP_PKEY_fromdata(ctx.get(), &new_pub_key, EVP_PKEY_PUBLIC_KEY, params.get()) != 1) {
        throw error::key::RuntimeError("Failed on EVP_PKEY_fromdata");
    }

    return std::make_unique<Key>(new_pub_key, ResourceOwnership::Transfer);
}

namespace factory {

    // Move to a KeyGenerator class?
    EVP_PKEY* generate_key_ex(const char* key_type_name, const OSSL_PARAM* params) {
        if (!key_type_name) {
            return nullptr;
        }

        EVP_PKEY* pkey = nullptr;

        // Create a context for key generation based on algorithm name
        evp_pkey_ctx_ptr ctx(EVP_PKEY_CTX_new_from_name(nullptr, key_type_name, nullptr), EVP_PKEY_CTX_free);
        if (!ctx) {
            throw error::key::RuntimeError("Failed on EVP_PKEY_CTX_new_from_name");
        }

        if (EVP_PKEY_keygen_init(ctx.get()) != 1) {
            throw error::key::RuntimeError("Failed on EVP_PKEY_keygen_init");
        }

        // Optionally set parameters
        // Note: EVP_PKEY_CTX_set_params only works after EVP_PKEY_keygen_init is called
        if (params && EVP_PKEY_CTX_set_params(ctx.get(), params) != 1) {
            throw error::key::RuntimeError("Failed on EVP_PKEY_CTX_set_params");
        }

        // Generate the key
        if (EVP_PKEY_generate(ctx.get(), &pkey) != 1) {
            throw error::key::RuntimeError("Failed on EVP_PKEY_generate");
        }

        return pkey;
    }

    EVP_PKEY* generate_key_with_paramgen(const char* key_type_name, const OSSL_PARAM* paramgen_params) {
        if (!key_type_name) {
            throw error::key::InvalidArgumentError("key_type_name must not be null");
        }

        // Step 1: generate the domain parameters
        evp_pkey_ctx_ptr param_ctx(EVP_PKEY_CTX_new_from_name(nullptr, key_type_name, nullptr), EVP_PKEY_CTX_free);
        if (!param_ctx) {
            throw error::key::RuntimeError("Failed on EVP_PKEY_CTX_new_from_name");
        }

        if (EVP_PKEY_paramgen_init(param_ctx.get()) != 1) {
            throw error::key::RuntimeError("Failed on EVP_PKEY_paramgen_init");
        }

        if (paramgen_params && EVP_PKEY_CTX_set_params(param_ctx.get(), paramgen_params) != 1) {
            throw error::key::RuntimeError("Failed on EVP_PKEY_CTX_set_params");
        }

        EVP_PKEY* raw_domain_params = nullptr;
        if (EVP_PKEY_generate(param_ctx.get(), &raw_domain_params) != 1) {
            throw error::key::RuntimeError("Failed on EVP_PKEY_generate (paramgen)");
        }
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> domain_params(raw_domain_params, EVP_PKEY_free);

        // Step 2: generate the key from the domain parameters
        evp_pkey_ctx_ptr key_ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, domain_params.get(), nullptr), EVP_PKEY_CTX_free);
        if (!key_ctx) {
            throw error::key::RuntimeError("Failed on EVP_PKEY_CTX_new_from_pkey");
        }

        if (EVP_PKEY_keygen_init(key_ctx.get()) != 1) {
            throw error::key::RuntimeError("Failed on EVP_PKEY_keygen_init");
        }

        EVP_PKEY* pkey = nullptr;
        if (EVP_PKEY_generate(key_ctx.get(), &pkey) != 1) {
            throw error::key::RuntimeError("Failed on EVP_PKEY_generate (keygen)");
        }

        return pkey;
    }

} // namespace factory

} // namespace sslpkix