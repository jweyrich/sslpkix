#pragma once

#include "sslpkix/bio_wrapper.h"
#include "sslpkix/iosink.h"
#include "sslpkix/exception.h"
#include "sslpkix/x509/key_capabilities.h"
#include "sslpkix/x509/key_traits.h"
#include <algorithm> // For std::min
#include <cstdio> // For FILE
#include <cstring> // For std::memcpy and std::strlen
#include <limits> // For std::numeric_limits
#include <memory> // For std::unique_ptr
#include <string>
#include <type_traits> // For std::enable_if_t and std::is_invocable_v
#include <utility> // For std::forward and std::move
#include <vector>
#include <openssl/decoder.h> // For OSSL_DECODER_CTX_new_for_pkey
#include <openssl/err.h> // For ERR_clear_error, ERR_set_mark, ERR_pop_to_mark
#include <openssl/evp.h> // For EVP_PKEY
#include <openssl/pem.h> // For PEM_read_*, PEM_write_*, etc
#include <openssl/x509.h> // For d2i_PUBKEY_ex, i2d_PUBKEY, i2d_X509_PUBKEY, i2d_PKCS8PrivateKey_bio

namespace sslpkix {

namespace detail {

/**
 * @brief Opens `sink` read-only over a copy of `pem_data`.
 *
 * @throws `error::iosink::InvalidArgumentError` if `pem_data` is empty or too large.
 */
inline void open_memory_sink(MemorySink& sink, const std::string& pem_data) {
    if (pem_data.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
        throw error::iosink::InvalidArgumentError("PEM data is too large");
    }
    sink.open_ro(pem_data.data(), static_cast<int>(pem_data.size()));
}

/**
 * @brief Returns what `write` writes to a new read-write memory sink.
 */
template <typename Write>
std::string write_to_string(Write&& write) {
    MemorySink sink;
    sink.open_rw();
    std::forward<Write>(write)(sink);
    return sink.read_all();
}

/**
 * @brief Returns the size of `der` as the `long` that the `d2i_*` functions take.
 *
 * @throws `exception::InvalidArgumentError` if `der` is larger than a `long` can hold.
 */
inline long der_length(const std::vector<unsigned char>& der) {
    if (der.size() > static_cast<size_t>(std::numeric_limits<long>::max())) {
        throw exception::InvalidArgumentError("DER data is too large");
    }
    return static_cast<long>(der.size());
}

/**
 * @brief Returns `object` encoded by `i2d`, or an empty vector if it cannot be encoded.
 */
template <typename T>
std::vector<unsigned char> encode_der(int (*i2d)(const T*, unsigned char**), const T* object) {
    const int length = i2d(object, nullptr);
    if (length <= 0) {
        return {};
    }
    std::vector<unsigned char> der(static_cast<size_t>(length));
    unsigned char* p = der.data();
    if (i2d(object, &p) != length) {
        return {};
    }
    return der;
}

/**
 * @brief A `pem_password_cb` that never asks for a passphrase.
 *
 * `userdata` is the NUL-terminated passphrase, or nullptr for none. Every PEM read passes
 * this callback, because a null callback makes OpenSSL fall back to its default one, which
 * asks for the passphrase on the controlling terminal and blocks until it gets an answer.
 * With no passphrase this returns -1, so reading an encrypted PEM fails instead. A
 * passphrase longer than `size` is truncated, as OpenSSL's default callback does.
 */
inline int pem_password_no_prompt(char* buf, int size, int /*rwflag*/, void* userdata) {
    if (!userdata || !buf || size <= 0) {
        return -1;
    }
    const char* password = static_cast<const char*>(userdata);
    const size_t length = std::min(std::strlen(password), static_cast<size_t>(size));
    std::memcpy(buf, password, length);
    return static_cast<int>(length);
}

} // namespace detail

/**
 * @brief A public key: a value type that holds a reference to an OpenSSL `EVP_PKEY`.
 *
 * Copies share the same `EVP_PKEY`: copying a key increments its reference count
 * (`EVP_PKEY_up_ref`), and the last copy to be destroyed frees it. Moving a key leaves the
 * source empty, and that moved-from state is the only one in which `has_handle()` is false.
 * Every other `PublicKey` holds a key with a public part.
 *
 * A `PublicKey` is created by a named constructor (`from_pem`, `from_file`, `from_memory`,
 * `from_der`, `wrap`), by `PrivateKey::public_key()`, by `Certificate::pubkey()` or
 * `CertificateRequest::pubkey()`, or by copying a `PrivateKey`. A copy of a `PrivateKey`
 * shares the private key's `EVP_PKEY`, which still contains the private part. The methods
 * of `PublicKey` only ever use or write the public part. Use `PrivateKey::public_key()`
 * to get a key that contains no private material.
 */
class PublicKey {
public:
    /**
     * @brief Returns the `KeyType` for an `EVP_PKEY_*` algorithm id, or `KeyType::UNKNOWN`.
     */
    static KeyType algorithm_to_key_type(int algorithm) noexcept {
        switch (algorithm) {
            case EVP_PKEY_NONE: return KeyType::UNKNOWN;
#ifndef OPENSSL_NO_RSA
            case EVP_PKEY_RSA: return KeyType::RSA;
#endif
#ifndef OPENSSL_NO_DSA
            case EVP_PKEY_DSA: return KeyType::DSA;
#endif
#ifndef OPENSSL_NO_DH
            case EVP_PKEY_DH: return KeyType::DH;
#endif
#ifndef OPENSSL_NO_EC
            case EVP_PKEY_EC: return KeyType::EC;
#endif
            case EVP_PKEY_ED25519: return KeyType::ED25519;
            case EVP_PKEY_ED448: return KeyType::ED448;
            case EVP_PKEY_X25519: return KeyType::X25519;
            case EVP_PKEY_X448: return KeyType::X448;
            default: return KeyType::UNKNOWN;
        }
    }

    /**
     * @brief Wraps an existing `EVP_PKEY`. The key's reference count is incremented, so the
     * caller keeps its own reference and must still free it.
     *
     * @throws `error::key::InvalidArgumentError` if `handle` is null or has no public part.
     * @throws `error::key::RuntimeError` if the reference count cannot be incremented.
     */
    static PublicKey wrap(EVP_PKEY* handle) {
        if (!handle) {
            throw error::key::InvalidArgumentError("Cannot wrap a null key");
        }
        if (!detail::has_public_key(handle)) {
            throw error::key::InvalidArgumentError("Cannot wrap a key that has no public part");
        }
        return PublicKey(share(handle));
    }

    /**
     * @brief Reads a PEM-encoded public key (SubjectPublicKeyInfo) from the sink.
     *
     * @throws `error::key::RuntimeError` if the sink does not contain a valid PEM public key.
     */
    static PublicKey from_pem(IoSink& sink) {
        ERR_clear_error();
        EVP_PKEY* key = PEM_read_bio_PUBKEY_ex(sink.handle(), nullptr, detail::pem_password_no_prompt,
                                               nullptr, nullptr, nullptr);
        if (!key) {
            throw error::key::RuntimeError("Failed to load public key from " + sink.source());
        }
        return PublicKey(detail::handle_ptr(key));
    }

    /**
     * @brief Reads a PEM-encoded public key (SubjectPublicKeyInfo) from a file.
     *
     * @throws `error::iosink::RuntimeError` if the file cannot be opened.
     * @throws `error::key::RuntimeError` if the file does not contain a valid PEM public key.
     */
    static PublicKey from_file(const std::string& filename) {
        FileSink sink;
        sink.open(filename, "r");
        return from_pem(sink);
    }

    /**
     * @brief Reads a PEM-encoded public key (SubjectPublicKeyInfo) from memory.
     *
     * @throws `error::iosink::InvalidArgumentError` if `pem_data` is empty or too large.
     * @throws `error::key::RuntimeError` if `pem_data` is not a valid PEM public key.
     */
    static PublicKey from_memory(const std::string& pem_data) {
        MemorySink sink;
        detail::open_memory_sink(sink, pem_data);
        return from_pem(sink);
    }

    /**
     * @brief Decodes a DER-encoded public key (SubjectPublicKeyInfo). The key must take up
     * all `length` bytes.
     *
     * @throws `error::key::InvalidArgumentError` if `der` is null or `length` is not positive.
     * @throws `error::key::RuntimeError` if `der` is not a valid DER public key, or has bytes after it.
     */
    static PublicKey from_der(const unsigned char* der, long length) {
        if (!der || length <= 0) {
            throw error::key::InvalidArgumentError("DER data cannot be empty");
        }
        const unsigned char* p = der;
        ERR_clear_error();
        detail::handle_ptr key(d2i_PUBKEY_ex(nullptr, &p, length, nullptr, nullptr));
        if (!key) {
            throw error::key::RuntimeError("Failed to decode DER public key");
        }
        if (p != der + length) {
            throw error::key::RuntimeError("Unexpected data after the DER public key");
        }
        return PublicKey(std::move(key));
    }

    /**
     * @brief Decodes a DER-encoded public key (SubjectPublicKeyInfo). The key must take up
     * the whole vector.
     *
     * @throws `error::key::InvalidArgumentError` if `der` is empty or too large.
     * @throws `error::key::RuntimeError` if `der` is not a valid DER public key, or has bytes after it.
     */
    static PublicKey from_der(const std::vector<unsigned char>& der) {
        return from_der(der.data(), detail::der_length(der));
    }

    /**
     * @brief Copies share the `EVP_PKEY` (its reference count is incremented).
     * Copying a moved-from key gives another moved-from key.
     */
    PublicKey(const PublicKey& other) : _handle(share(other._handle.get())) {}

    PublicKey& operator=(const PublicKey& other) {
        if (this != &other) {
            _handle = share(other._handle.get());
        }
        return *this;
    }

    PublicKey(PublicKey&& other) noexcept = default;
    PublicKey& operator=(PublicKey&& other) noexcept = default;
    virtual ~PublicKey() = default;

    /**
     * @brief Returns the underlying `EVP_PKEY`, for calls to the OpenSSL API. The key keeps
     * ownership: call `EVP_PKEY_up_ref` to keep the handle beyond the lifetime of every copy.
     * Returns null only for a moved-from key.
     */
    EVP_PKEY* handle() const noexcept {
        return _handle.get();
    }

    /**
     * @brief Returns false only for a moved-from key.
     */
    bool has_handle() const noexcept {
        return _handle != nullptr;
    }

    /**
     * @brief Returns the key's algorithm, or `KeyType::UNKNOWN` for a moved-from key
     * or an algorithm this library does not know.
     */
    KeyType algorithm() const noexcept {
        return algorithm_to_key_type(detail::get_algorithm_type(_handle.get()));
    }

    /**
     * @brief Returns the bit length of the key, or 0 if the size is not available.
     * @throws `error::key::LogicError` if the key was moved from.
     */
    int bit_length() const {
        return EVP_PKEY_get_bits(checked());
    }

    /**
     * @brief Returns the type name of the key, or "unknown" if it is not available.
     * @throws `error::key::LogicError` if the key was moved from.
     */
    std::string type_name() const {
        const char* name = EVP_PKEY_get0_type_name(checked());
        if (!name) {
            return "unknown";
        }
        return std::string(name);
    }

    /**
     * @brief Returns the base type of the key (EVP_PKEY_RSA, EVP_PKEY_EC, etc.).
     * @throws `error::key::LogicError` if the key was moved from.
     */
    int base_type() const {
        return EVP_PKEY_get_base_id(checked());
    }

    /**
     * @brief Returns true if the key's algorithm can sign. It says nothing about
     * whether this key holds a private part: only a `PrivateKey` can sign.
     * @throws `error::key::LogicError` if the key was moved from.
     */
    bool can_sign() const {
        return EVP_PKEY_can_sign(checked()) == 1;
    }

    /**
     * @brief Prints the public part of the key.
     * @throws `error::key::LogicError` if the key was moved from.
     */
    int print_ex(BIO* bio) const {
        return EVP_PKEY_print_public(bio, checked(), 0, nullptr);
    }

    /**
     * @brief Prints the public part of the key.
     * @return 0 if the output BIO cannot be created, otherwise the result of `print_ex`.
     * @throws `error::key::LogicError` if the key was moved from.
     */
    int print(FILE* stream = stdout) const {
        auto bio_out = BioWrapper(BIO_new_fp(stream, BIO_NOCLOSE));
        if (!bio_out) {
            return 0;
        }
        return print_ex(bio_out.get());
    }

    /**
     * @brief Writes the public part of the key to the sink in PEM format (SubjectPublicKeyInfo).
     * This writes only the public part, also when called on a `PrivateKey`.
     *
     * @throws `error::key::LogicError` if the key was moved from.
     * @throws `error::key::RuntimeError` if the key cannot be written.
     */
    void save(IoSink& sink) const {
        ERR_clear_error();
        if (!PEM_write_bio_PUBKEY(sink.handle(), checked())) {
            throw error::key::RuntimeError("Failed to save public key to " + sink.source());
        }
    }

    /**
     * @brief Returns the public part of the key in PEM format (SubjectPublicKeyInfo): what
     * `save` writes. This returns only the public part, also when called on a `PrivateKey`.
     *
     * @throws `error::key::LogicError` if the key was moved from.
     * @throws `error::key::RuntimeError` if the key cannot be written.
     */
    std::string to_pem() const {
        return detail::write_to_string([this](IoSink& sink) { save(sink); });
    }

    /**
     * @brief Returns the public part of the key in DER format (SubjectPublicKeyInfo).
     * This returns only the public part, also when called on a `PrivateKey`.
     *
     * @throws `error::key::LogicError` if the key was moved from.
     * @throws `error::key::RuntimeError` if the key cannot be encoded.
     */
    std::vector<unsigned char> to_der() const {
        const EVP_PKEY* key = checked();
        ERR_clear_error();
        std::vector<unsigned char> der = detail::encode_der(i2d_PUBKEY, key);
        if (der.empty()) {
            throw error::key::RuntimeError("Failed to encode public key");
        }
        return der;
    }

    /**
     * @brief Compares the public parts of two keys. A moved-from key equals only another
     * moved-from key. Keys of different types compare as different.
     */
    friend bool operator==(const PublicKey& lhs, const PublicKey& rhs) {
        if (!lhs._handle || !rhs._handle) {
            return lhs._handle == rhs._handle;
        }

        // EVP_PKEY_eq queues an error when it returns -1 or -2. Those results mean
        // "not equal" here, so drop the error instead of leaving it on the queue.
        ERR_set_mark();
        int result = EVP_PKEY_eq(lhs._handle.get(), rhs._handle.get());
        ERR_pop_to_mark();
        // See https://docs.openssl.org/3.1/man3/EVP_PKEY_eq//#return-values
        switch (result) {
            case 1: return true; // Keys are equal
            case 0: // Keys are different
            case -1: // Key types are different
            case -2: // Comparison is not supported
                return false;
            default: throw error::key::RuntimeError("Unexpected result from EVP_PKEY_eq");
        }
    }

    friend bool operator!=(const PublicKey& lhs, const PublicKey& rhs) {
        return !(lhs == rhs);
    }

protected:
    /**
     * @brief Takes ownership of `handle`, which must not be null.
     */
    explicit PublicKey(detail::handle_ptr handle) noexcept : _handle(std::move(handle)) {}

    /**
     * @brief Returns the handle, for methods that cannot work without one.
     *
     * @throws `error::key::LogicError` if the key was moved from.
     */
    EVP_PKEY* checked() const {
        if (!_handle) {
            throw error::key::LogicError("Key handle is null");
        }
        return _handle.get();
    }

    /**
     * @brief Returns a new reference to `handle`, or an empty pointer if `handle` is null.
     *
     * @throws `error::key::RuntimeError` if the reference count cannot be incremented.
     */
    static detail::handle_ptr share(EVP_PKEY* handle) {
        if (!handle) {
            return detail::handle_ptr();
        }
        if (EVP_PKEY_up_ref(handle) != 1) {
            throw error::key::RuntimeError("Failed to increment reference count of the key");
        }
        return detail::handle_ptr(handle);
    }

    detail::handle_ptr _handle;

    friend class PrivateKey; // For PrivateKey::public_key(), which builds a separate PublicKey
};

/**
 * @brief A key pair: a `PublicKey` whose `EVP_PKEY` also holds the private part.
 *
 * Every `PrivateKey`, except a moved-from one, holds a private part: the named constructors
 * generate one, read one, or reject a key without one. A `PrivateKey` can be passed wherever
 * a `PublicKey` is expected. The inherited methods (`save`, `to_pem`, `to_der`, `print`,
 * `operator==`) use only the public part. `save_private`, `to_pem_private`, `to_der_private`
 * and `print_private` write the private part.
 */
class PrivateKey : public PublicKey {
public:
    /**
     * @brief Wraps an existing `EVP_PKEY`. The key's reference count is incremented, so the
     * caller keeps its own reference and must still free it.
     *
     * @throws `error::key::InvalidArgumentError` if `handle` is null or has no private part.
     * @throws `error::key::RuntimeError` if the reference count cannot be incremented.
     */
    static PrivateKey wrap(EVP_PKEY* handle) {
        if (!handle) {
            throw error::key::InvalidArgumentError("Cannot wrap a null key");
        }
        if (!detail::has_private_key(handle)) {
            throw error::key::InvalidArgumentError("Cannot wrap a key that has no private part");
        }
        return PrivateKey(share(handle));
    }

    /**
     * @brief Reads a PEM-encoded private key from the sink.
     *
     * @param password Passphrase for an encrypted key, or nullptr. Nothing ever asks for a
     * passphrase: without one, an encrypted key fails to load.
     *
     * @throws `error::key::RuntimeError` if the sink does not contain a valid private key,
     * or the password is wrong.
     */
    static PrivateKey from_pem(IoSink& sink, const char* password = nullptr) {
        ERR_clear_error();
        EVP_PKEY* key = PEM_read_bio_PrivateKey(sink.handle(), nullptr, detail::pem_password_no_prompt,
                                                const_cast<void*>(static_cast<const void*>(password)));
        if (!key) {
            throw error::key::RuntimeError("Failed to load private key from " + sink.source());
        }
        return PrivateKey(detail::handle_ptr(key));
    }

    /**
     * @brief Reads a PEM-encoded private key from a file.
     *
     * @param password Passphrase for an encrypted key, or nullptr. Nothing ever asks for a
     * passphrase: without one, an encrypted key fails to load.
     *
     * @throws `error::iosink::RuntimeError` if the file cannot be opened.
     * @throws `error::key::RuntimeError` if the file does not contain a valid private key,
     * or the password is wrong.
     */
    static PrivateKey from_file(const std::string& filename, const char* password = nullptr) {
        FileSink sink;
        sink.open(filename, "r");
        return from_pem(sink, password);
    }

    /**
     * @brief Reads a PEM-encoded private key from memory.
     *
     * @param password Passphrase for an encrypted key, or nullptr. Nothing ever asks for a
     * passphrase: without one, an encrypted key fails to load.
     *
     * @throws `error::iosink::InvalidArgumentError` if `pem_data` is empty or too large.
     * @throws `error::key::RuntimeError` if `pem_data` is not a valid private key,
     * or the password is wrong.
     */
    static PrivateKey from_memory(const std::string& pem_data, const char* password = nullptr) {
        MemorySink sink;
        detail::open_memory_sink(sink, pem_data);
        return from_pem(sink, password);
    }

    /**
     * @brief Decodes a DER-encoded private key: a PKCS#8 PrivateKeyInfo, a PKCS#8
     * EncryptedPrivateKeyInfo, or an algorithm-specific structure such as PKCS#1
     * RSAPrivateKey. The key must take up all `length` bytes.
     *
     * @param password Passphrase for an encrypted key, or nullptr. Nothing ever asks for a
     * passphrase: without one, an encrypted key fails to load.
     *
     * @throws `error::key::InvalidArgumentError` if `der` is null or `length` is not positive.
     * @throws `error::key::RuntimeError` if `der` is not a valid DER private key, has bytes
     * after it, or the password is wrong.
     */
    static PrivateKey from_der(const unsigned char* der, long length, const char* password = nullptr) {
        if (!der || length <= 0) {
            throw error::key::InvalidArgumentError("DER data cannot be empty");
        }
        ERR_clear_error();
        EVP_PKEY* decoded = nullptr;
        std::unique_ptr<OSSL_DECODER_CTX, decltype(&OSSL_DECODER_CTX_free)> ctx(
            OSSL_DECODER_CTX_new_for_pkey(&decoded, "DER", nullptr, nullptr, EVP_PKEY_KEYPAIR, nullptr, nullptr),
            OSSL_DECODER_CTX_free);
        if (!ctx) {
            throw error::key::RuntimeError("Failed to create a DER private key decoder");
        }
        if (password &&
            OSSL_DECODER_CTX_set_passphrase(ctx.get(), reinterpret_cast<const unsigned char*>(password), std::strlen(password)) != 1) {
            throw error::key::RuntimeError("Failed to set the passphrase of the DER private key decoder");
        }
        const unsigned char* p = der;
        size_t remaining = static_cast<size_t>(length);
        const int result = OSSL_DECODER_from_data(ctx.get(), &p, &remaining);
        detail::handle_ptr key(decoded);
        if (result != 1 || !key || !detail::has_private_key(key.get())) {
            throw error::key::RuntimeError("Failed to decode DER private key");
        }
        if (remaining != 0) {
            throw error::key::RuntimeError("Unexpected data after the DER private key");
        }
        return PrivateKey(std::move(key));
    }

    /**
     * @brief Decodes a DER-encoded private key. See `from_der(const unsigned char*, long, const char*)`.
     *
     * @throws `error::key::InvalidArgumentError` if `der` is empty or too large.
     * @throws `error::key::RuntimeError` if `der` is not a valid DER private key, has bytes
     * after it, or the password is wrong.
     */
    static PrivateKey from_der(const std::vector<unsigned char>& der, const char* password = nullptr) {
        return from_der(der.data(), detail::der_length(der), password);
    }

    /**
     * @brief Generates a key of the type described by `KeyTraits` (`traits::RSA`, `traits::EC`, ...).
     * The arguments are those of `KeyTraits::generate_key`.
     *
     * @throws `error::key::RuntimeError` if the key cannot be generated.
     */
    template <typename KeyTraits, typename... Args,
              std::enable_if_t<
                  std::is_invocable_v<decltype(traits::key_type_traits<KeyTraits>::generate_func), Args...>, int> = 0>
    static PrivateKey generate(Args&&... args) {
        static_assert(traits::is_key_type_supported_v<KeyTraits>, "Key type not supported");
        return PrivateKey(traits::key_type_traits<KeyTraits>::generate_func(std::forward<Args>(args)...));
    }

#ifndef OPENSSL_NO_RSA
    static PrivateKey generate_rsa(int bits = 2048) {
        return generate<traits::RSA>(bits);
    }
#endif

#ifndef OPENSSL_NO_DSA
    static PrivateKey generate_dsa(int pbits = 2048, int qbits = 256) {
        return generate<traits::DSA>(pbits, qbits);
    }
#endif

#ifndef OPENSSL_NO_DH
    static PrivateKey generate_dh(traits::DH::KeyGroup group = traits::DH::KeyGroup::MODP_2048) {
        return generate<traits::DH>(group);
    }
#endif

#ifndef OPENSSL_NO_EC
    static PrivateKey generate_ec(traits::EC::KeyGroup group = traits::EC::KeyGroup::P256) {
        return generate<traits::EC>(group);
    }
#endif

    static PrivateKey generate_ed(traits::ED::KeyGroup group = traits::ED::KeyGroup::ED25519) {
        return PrivateKey(traits::ED::generate_key(group));
    }

    static PrivateKey generate_x25519() {
        return generate<traits::X25519>();
    }

    static PrivateKey generate_x448() {
        return generate<traits::X448>();
    }

    PrivateKey(const PrivateKey&) = default;
    PrivateKey& operator=(const PrivateKey&) = default;
    PrivateKey(PrivateKey&&) noexcept = default;
    PrivateKey& operator=(PrivateKey&&) noexcept = default;
    ~PrivateKey() override = default;

    /**
     * @brief Returns a new key that holds only the public part of this one.
     *
     * @throws `error::key::LogicError` if the key was moved from.
     * @throws `error::key::RuntimeError` if the public part cannot be extracted.
     */
    PublicKey public_key() const;

    /**
     * @brief Writes the key, including its private part, to the sink in unencrypted PEM format (PKCS#8).
     *
     * @throws `error::key::LogicError` if the key was moved from.
     * @throws `error::key::RuntimeError` if the key cannot be written.
     */
    void save_private(IoSink& sink) const {
        ERR_clear_error();
        if (!PEM_write_bio_PrivateKey(sink.handle(), checked(), nullptr, nullptr, 0, nullptr, nullptr)) {
            throw error::key::RuntimeError("Failed to save private key to " + sink.source());
        }
    }

    /**
     * @brief Returns the key, including its private part, in unencrypted PEM format
     * (PKCS#8): what `save_private` writes.
     *
     * @throws `error::key::LogicError` if the key was moved from.
     * @throws `error::key::RuntimeError` if the key cannot be written.
     */
    std::string to_pem_private() const {
        return detail::write_to_string([this](IoSink& sink) { save_private(sink); });
    }

    /**
     * @brief Returns the key, including its private part, in unencrypted DER format
     * (PKCS#8 PrivateKeyInfo).
     *
     * @throws `error::key::LogicError` if the key was moved from.
     * @throws `error::key::RuntimeError` if the key cannot be encoded.
     */
    std::vector<unsigned char> to_der_private() const {
        EVP_PKEY* key = checked();
        const std::string der = detail::write_to_string([key](IoSink& sink) {
            ERR_clear_error();
            if (i2d_PKCS8PrivateKey_bio(sink.handle(), key, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
                throw error::key::RuntimeError("Failed to encode private key");
            }
        });
        return std::vector<unsigned char>(der.begin(), der.end());
    }

    /**
     * @brief Prints the key, including its private part.
     * @throws `error::key::LogicError` if the key was moved from.
     */
    int print_private_ex(BIO* bio) const {
        return EVP_PKEY_print_private(bio, checked(), 0, nullptr);
    }

    /**
     * @brief Prints the key, including its private part, to `stream`.
     * @return 0 if the output BIO cannot be created, otherwise the result of `print_private_ex`.
     * @throws `error::key::LogicError` if the key was moved from.
     */
    int print_private(FILE* stream) const {
        auto bio_out = BioWrapper(BIO_new_fp(stream, BIO_NOCLOSE));
        if (!bio_out) {
            return 0;
        }
        return print_private_ex(bio_out.get());
    }

private:
    /**
     * @brief Takes ownership of `handle`, which must not be null and must hold a private part.
     */
    explicit PrivateKey(detail::handle_ptr handle) noexcept : PublicKey(std::move(handle)) {}
};

namespace detail {

/**
 * @brief Returns a new key decoded from the SubjectPublicKeyInfo of a certificate or request.
 *
 * `X509_get0_pubkey` and `X509_REQ_get0_pubkey` cannot be used for this: `X509_set_pubkey`
 * and `X509_REQ_set_pubkey` keep a reference to the `EVP_PKEY` they were given, and those
 * getters return it, so they hand back the signer's key pair, private part included.
 *
 * @throws `error::key::RuntimeError` if there is no public key, or it cannot be decoded.
 */
inline PublicKey decode_spki(const X509_PUBKEY* spki) {
    ERR_clear_error();
    if (!spki) {
        throw error::key::RuntimeError("Failed to get public key");
    }
    unsigned char* der = nullptr;
    const int length = i2d_X509_PUBKEY(spki, &der);
    std::unique_ptr<unsigned char, void (*)(unsigned char*)> der_guard(der, [](unsigned char* ptr) { OPENSSL_free(ptr); });
    if (length <= 0) {
        throw error::key::RuntimeError("Failed to get public key");
    }
    // A SubjectPublicKeyInfo can encode but not decode, for example when no decoder supports its algorithm.
    // from_der's exception then holds the decoder's errors, and has taken them off the queue.
    try {
        return PublicKey::from_der(der, length);
    } catch (const exception::RuntimeError& e) {
        throw error::key::RuntimeError("Failed to get public key", e.errors());
    }
}

} // namespace detail

} // namespace sslpkix
