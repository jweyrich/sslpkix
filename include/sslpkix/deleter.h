#pragma once

#include <openssl/crypto.h> // For OPENSSL_free

namespace sslpkix {

/**
 * @brief A `std::unique_ptr` deleter that calls the OpenSSL free function `Fn`,
 * for example `std::unique_ptr<BIGNUM, FreeWith<&BN_free>>`.
 * @note Unlike `decltype(&BN_free)`, it holds no function pointer, so the
 *       `std::unique_ptr` is the size of a raw pointer and needs no deleter argument.
 * @note `std::unique_ptr` never calls its deleter with a null pointer.
 */
template <auto Fn>
struct FreeWith {
    template <typename T>
    void operator()(T* ptr) const noexcept {
        Fn(ptr);
    }
};

/**
 * @brief A `std::unique_ptr` deleter for memory OpenSSL allocated, such as DER or hex buffers.
 * @note `OPENSSL_free` is a macro, so `FreeWith` cannot take it.
 */
struct OpenSSLFree {
    void operator()(void* ptr) const noexcept {
        OPENSSL_free(ptr);
    }
};

} // namespace sslpkix
