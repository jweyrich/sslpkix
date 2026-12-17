#pragma once

#include "sslpkix/x509/key.h"
#include "sslpkix/x509/key_traits.h"
#include <type_traits> // For std::enable_if_t, std::is_invocable_v, etc.
#include <openssl/evp.h> // For EVP_PKEY
#include <openssl/types.h> // For OSSL_PARAM

namespace sslpkix {

// Factory functions for creating keys
namespace factory {

    inline std::unique_ptr<Key> make_key() {
        try {
            return std::make_unique<Key>();
        } catch (const std::exception& e) {
            return nullptr;
        }
    }

    inline std::unique_ptr<PrivateKey> make_private_key() {
        try {
            return std::make_unique<PrivateKey>();
        } catch (const std::exception& e) {
            return nullptr;
        }
    }

    // Factory function to generate a key based on type
    template<typename KeyType, typename... Args,
        std::enable_if_t<
            std::is_invocable_v<decltype(traits::key_type_traits<KeyType>::generate_func), Args...>, int> = 0>
    inline EVP_PKEY* generate_key(Args&&... args) {
        static_assert(traits::is_key_type_supported_v<KeyType>, "Key type not supported");
        return traits::key_type_traits<KeyType>::generate_func(std::forward<Args>(args)...);
    }

    inline EVP_PKEY* generate_key_rsa(int bits = 2048) {
        using key_type = traits::RSA;
        return traits::key_type_traits<key_type>::generate_func(bits);
    }

    inline EVP_PKEY* generate_key_dsa(int pbits = 2048, int qbits = 256) {
        using key_type = traits::DSA;
        return traits::key_type_traits<key_type>::generate_func(pbits, qbits);
    }

    inline EVP_PKEY* generate_key_dh(traits::DH::KeyGroup group = traits::DH::KeyGroup::MODP_2048) {
        using key_type = traits::DH;
        return traits::key_type_traits<key_type>::generate_func(group);
    }

    inline EVP_PKEY* generate_key_ec(traits::EC::KeyGroup group = traits::EC::KeyGroup::P256) {
        using key_type = traits::EC;
        return traits::key_type_traits<key_type>::generate_func(group);
    }

    inline EVP_PKEY* generate_key_ed(traits::ED::KeyGroup group = traits::ED::KeyGroup::ED25519) {
        using key_type = traits::ED;
        return traits::key_type_traits<key_type>::generate_func(group);
    }

} // namespace factory

} // namespace sslpkix