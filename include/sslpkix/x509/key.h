#pragma once

#include "sslpkix/bio_wrapper.h"
#include "sslpkix/iosink.h"
#include "sslpkix/exception.h"
#include "sslpkix/resource_ownership.h"
#include "sslpkix/x509/key_capabilities.h"
#include "sslpkix/x509/key_traits.h"
#include <iostream>
#include <limits> // For std::numeric_limits
#include <memory> // For std::unique_ptr and std::move
#include <openssl/err.h> // For ERR_set_mark, ERR_pop_to_mark
#include <openssl/evp.h> // For EVP_PKEY
#include <openssl/pem.h> // For PEM_read_*, PEM_write_*, etc

namespace sslpkix {

/**
 * @brief The Key class represents a cryptographic key, encapsulating an OpenSSL EVP_PKEY handle.
 * It provides methods to create, manage, and manipulate cryptographic keys, including public and private keys.
 * It supports various key types such as RSA, DSA, DH, EC, ED25519, ED448, X25519, and X448.
 * The class also includes methods for key generation, serialization, and extraction of public key parameters.
 */
class Key {
public:
    inline KeyType algorithm_to_key_type(int algorithm) const noexcept {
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
            // Add more cases as needed for other key types
            default: return KeyType::UNKNOWN;
        }
    }

protected:
    detail::handle_ptr _handle{nullptr, detail::EVP_PKEY_Deleter()};

    /**
     * @brief This constructor is a protected, explicit, and inline constructor used for creating an empty key, primarily
     * intended for use by derived classes. If the `create_handle` parameter is true, it initializes a new key by invoking
     * `create_new_key()` and assigns a unique `key_id` using a static counter.
     *
     * @param auto_create_handle If true, a new EVP_PKEY is created and stored in _handle; otherwise, the _handle is left uninitialized.
     *
     * @throws `error::key::BadAllocError` if the key creation fails.
     *
     * @note 1. This constructor is not intended for direct use outside of the class hierarchy.
     * @note 2. The `key_id` is assigned a unique value from a static counter to uniquely identify each key instance.
     * @note 3. This constructor is used to create a new key when the `Key` object is instantiated without any parameters or when a new key is explicitly requested.
     */
    explicit Key(bool auto_create_handle) {
        if (auto_create_handle) {
            create_new_key();
        }
        key_id = static_key_counter++;
        // std::cout << "Creating key (default) " << key_id << std::endl;
    }

    // Helper method to create a new EVP_PKEY
    void create_new_key() {
        auto new_key = EVP_PKEY_new();
        if (!new_key) {
            throw error::key::BadAllocError("Failed to create new key");
        }
        // std::cout << "Created new key " << new_key << std::endl;
        _handle.reset(new_key);
    }

    int key_id = 0;
    static int static_key_counter;

public:
    /**
     * @brief This inline default constructor initializes a new key by delegating to another constructor with a true argument.
     * It simplifies the creation of a key with default behavior.
     */
    Key() : Key(true) {}

    /**
     * @brief This constructor initializes a Key object using an external EVP_PKEY handle without creating a new key.
     * It assigns a unique key ID and sets the external handle.
     *
     * @param external_handle The existing EVP_PKEY handle to wrap.
     * @param ownership The ownership semantics for the handle. If set to `ResourceOwnership::Transfer`, the Key will take ownership of the handle and free it when destroyed.
     *
     * @throws `error::key::RuntimeError` if the reference count increment fails when ownership is not transferred.
     */
    explicit Key(EVP_PKEY* external_handle, const ResourceOwnership ownership) {
        key_id = static_key_counter++;
        // auto provider = EVP_PKEY_get0_provider(external_handle);
        // if (!provider) {
        //     throw error::key::InvalidArgumentError("Cannot assign a legacy key");
        // }
        // std::cout << "Creating key (external) " << key_id << std::endl;
        set_external_handle(external_handle, ownership);
    }

    // Move constructor
    Key(Key&& other) noexcept : _handle(std::move(other._handle)), key_id(other.key_id) {
        other._handle.reset(); // Ensure moved-from key is in a valid state
        // std::cout << "Creating key (move) " << other.key_id << std::endl;
    }

    // Move assignment
    Key& operator=(Key&& other) noexcept {
        // std::cout << "Moving Key " << other.key_id << " to " << key_id << std::endl;
        _handle = std::move(other._handle);
        key_id = std::move(other.key_id);
        other._handle.reset(); // Ensure moved-from key is in a valid state
        return *this;
    }

    // Virtual destructor
    // virtual ~Key() = default;
    virtual ~Key() {
        // std::cout << "Destroying key " << key_id << std::endl;
    }

    // Get raw handle (for C API compatibility)
    inline detail::handle_type* handle() const noexcept {
        return _handle.get();
    }

    inline bool has_handle() const noexcept {
        return _handle.get() != nullptr;
    }

    /**
     * @brief Returns true if the key has a public key.
     */
    bool has_public_key() const noexcept {
        if (!has_handle()) {
            return false;
        }
        return detail::has_public_key(_handle.get());
    }

    /**
     * @brief Returns true if the key has a private key.
     */
    bool has_private_key() const noexcept {
        if (!has_handle()) {
            return false;
        }
        return detail::has_private_key(_handle.get());
    }



    // Get algorithm type
    KeyType algorithm() const {
        int algorithm = detail::get_algorithm_type(_handle.get());
        return algorithm_to_key_type(algorithm);
    }

    /**
     * @brief Returns the bit length of the key, or 0 if the size is not available.
     * @throws `error::key::LogicError` if the key handle is null.
     */
    int bit_length() const {
        return EVP_PKEY_get_bits(checked());
    }

    /**
     * @brief Returns the type name of the key, or "unknown" if it is not available.
     * @throws `error::key::LogicError` if the key handle is null.
     */
    std::string type_name() const {
        const char* name = EVP_PKEY_get0_type_name(checked());
        if (!name) {
            return "unknown";
        }
        return std::string(name);
    }

    /**
     * @brief Returns the base type of the key (EVP_PKEY_RSA, EVP_PKEY_EC, etc.),
     * or EVP_PKEY_NONE if the key has no type yet.
     * @throws `error::key::LogicError` if the key handle is null.
     */
    int base_type() const {
        return EVP_PKEY_get_base_id(checked());
    }

    /**
     * @brief Returns true if the key can be used to sign data.
     * @note It does not mean that the key is a private key.
     * @throws `error::key::LogicError` if the key handle is null.
     */
    bool can_sign() const {
        return EVP_PKEY_can_sign(checked()) == 1;
    }

    /**
     * @brief Assign an existing key to this Key object.
     *
     * @param key The existing EVP_PKEY to assign.
     * @param ownership The ownership semantics for the handle. If set to `ResourceOwnership::Transfer`, the Key will take ownership of the handle and free it when destroyed.
     */
    void assign(EVP_PKEY* key, const ResourceOwnership ownership) {
        if (!key) {
            throw error::key::InvalidArgumentError("Cannot assign a null key");
        }
        auto provider = EVP_PKEY_get0_provider(key);
        if (!provider) {
            throw error::key::InvalidArgumentError("Cannot assign a legacy key");
        }

        if (!should_own_resource(ownership)) {
            // If we are not transferring ownership, we need to increment the reference count.
            // This is necessary to ensure that the key is not freed while this Key object is still using it.
            if (!EVP_PKEY_up_ref(key)) {
                throw error::key::RuntimeError("Failed to increment reference count of the key");
            }
        }

        _handle.reset(key);
    }

    /**
     * @brief Copies the contents of an existing key to this Key object.
     *
     * @param key The existing EVP_PKEY to copy.
     *
     * @note This method creates a new EVP_PKEY by duplicating the existing key.
     * It copies both the public and private key information if available.
     */
    void copy(const EVP_PKEY* key) {
        if (!key) {
            throw error::key::InvalidArgumentError("Cannot copy from a null key");
        }

        auto mem = BioWrapper(BIO_new(BIO_s_mem()));
        if (!mem) {
            throw error::key::BadAllocError("Failed to create BIO for key serialization");
        }

        if (detail::has_private_key(key)) {
            // If the key has a private key, write both private and public keys
            if (!PEM_write_bio_PrivateKey(mem.get(), key, nullptr, nullptr, 0, nullptr, nullptr)) {
                throw error::key::RuntimeError("Failed to write private key to BIO");
            }
            EVP_PKEY* copy = PEM_read_bio_PrivateKey_ex(mem.get(), nullptr, nullptr, nullptr, nullptr, nullptr);
            _handle.reset(copy);
        } else {
            // Always write the public key, even if the private key is not present
            if (!PEM_write_bio_PUBKEY(mem.get(), key)) {
                throw error::key::RuntimeError("Failed to write public key to BIO");
            }
            EVP_PKEY* copy = PEM_read_bio_PUBKEY_ex(mem.get(), nullptr, nullptr, nullptr, nullptr, nullptr);
            _handle.reset(copy);
        }
    }

    /**
     * @throws `error::key::LogicError` if the key handle is null.
     */
    virtual int print_ex(BIO* bio) const {
        return EVP_PKEY_print_public(bio, checked(), 0, NULL);
    }

    /**
     * @throws `error::key::LogicError` if the key handle is null.
     */
    virtual int print(FILE* stream = stdout) const {
        auto bio_out = BioWrapper(BIO_new_fp(stream, BIO_NOCLOSE));
        int ret = print_ex(bio_out.get());
        return ret;
    }

    /**
     * @brief Loads a PEM-encoded public key (SubjectPublicKeyInfo) from the sink, replacing the current key.
     *
     * @param sink The sink to read from.
     * @param password Unused: public keys are not encrypted. Derived classes may use it.
     *
     * @throws `error::key::RuntimeError` if the sink does not contain a valid PEM public key.
     * The current key is left unchanged in that case.
     */
    virtual void load(IoSink& sink, const char* password [[maybe_unused]]) {
        EVP_PKEY* new_key = PEM_read_bio_PUBKEY_ex(sink.handle(), nullptr, nullptr, nullptr, nullptr, nullptr);
        if (!new_key) {
            throw error::key::RuntimeError("Failed to load public key from " + sink.source());
        }
        _handle.reset(new_key);
    }

    /**
     * @brief Saves the public key to the sink in PEM format (SubjectPublicKeyInfo).
     * Only the public part is written, even if the key also holds a private key.
     *
     * @param sink The sink to write to.
     *
     * @throws `error::key::LogicError` if the key handle is null.
     * @throws `error::key::RuntimeError` if the key cannot be written.
     */
    virtual void save(IoSink& sink) const {
        if (!PEM_write_bio_PUBKEY(sink.handle(), checked())) {
            throw error::key::RuntimeError("Failed to save public key to " + sink.source());
        }
    }

    // Comparison operators

    /**
     * @brief Compares two keys for equality.
     * @note This method compares the keys based solely on their public key information.
     * If keys are not valid, it will compare the handles directly.
     * It does not compare the private key information.
     * If you want to compare the private keys, you should use the has_private_key() method
     * to check if both keys have a private key, and then compare the public key information.
     * @return true if the keys are equal, false otherwise.
     */
    friend bool operator==(const Key& lhs, const Key& rhs) {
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
            case -2: // Comparison is not supported, e.g. empty keys
                return false;
            default: throw error::key::RuntimeError("Unexpected result from EVP_PKEY_eq");
        }
    }

    friend bool operator!=(const Key& lhs, const Key& rhs) {
        return !(lhs == rhs);
    }

    /**
     * @brief Returns the public key (only) from a private key.
     *
     * @return A unique_ptr to a Key object containing only the public key.
     *
     * @note This is a convenience method that extracts the public key from the private key.
     */
    std::unique_ptr<Key> pubkey() const;

protected:
    /**
     * @brief Returns the handle, for methods that cannot work without one.
     * A key has a null handle after it is moved from, or when it was constructed from a null handle.
     *
     * @throws `error::key::LogicError` if the key handle is null.
     */
    detail::handle_type* checked() const {
        if (!_handle) {
            throw error::key::LogicError("Key handle is null");
        }
        return _handle.get();
    }

    /**
     * @brief Sets an external EVP_PKEY handle for the key.
     * This method allows the Key object to wrap an existing EVP_PKEY handle.
     *
     * @param handle The external EVP_PKEY handle to set.
     * @param ownership The ownership semantics for the handle. If set to `ResourceOwnership::Transfer`, the Key will take ownership of the handle and free it when destroyed.
     *
     * @throws `error::key::RuntimeError` if the reference count increment fails.
     */
    void set_external_handle(EVP_PKEY* handle, const ResourceOwnership ownership) {
        if (!handle) {
            _handle.reset();
            return;
        }

        if (!should_own_resource(ownership)) {
            // If we are not transferring ownership, we need to increment the reference count.
            if (!EVP_PKEY_up_ref(handle)) {
                throw error::key::RuntimeError("Failed to increment reference count of the external key");
            }
        }
        _handle.reset(handle);
    }

    friend class Certificate;
    friend class CertificateRequest;
};

class PrivateKey : public Key {
public:
    // Default constructor - creates a new private key
    PrivateKey() : Key(true) {}

    // Constructor for external handle (does not create new key)
    explicit PrivateKey(EVP_PKEY* external_handle, const ResourceOwnership ownership) : Key(external_handle, ownership) {}

    // Move constructor
    PrivateKey(PrivateKey&& other) noexcept : Key(std::move(other)) {}

    // Move assignment
    PrivateKey& operator=(PrivateKey&& other) noexcept {
        // std::cout << "Moving PrivateKey " << other.key_id << " to " << key_id << std::endl;
        _handle = std::move(other._handle);
        key_id = std::move(other.key_id);
        other._handle.reset(); // Ensure moved-from key is in a valid state
        return *this;
    }

    // Constructor that loads from IoSink
    explicit PrivateKey(IoSink& sink, const char* password = nullptr) : Key(false) {
        load(sink, password);
    }

    virtual ~PrivateKey() {
        // std::cout << "Destroying PrivateKey " << key_id << std::endl;
    }

    /**
     * @throws `error::key::LogicError` if the key handle is null.
     */
    virtual int print_ex(BIO* bio) const override {
        return EVP_PKEY_print_private(bio, checked(), 0, NULL);
    }

    // Load private key from IoSink
    void load(IoSink& sink, const char* password = nullptr) override {
        auto new_key = PEM_read_bio_PrivateKey(sink.handle(), nullptr, nullptr,
            const_cast<void*>(static_cast<const void*>(password)));
        if (!new_key) {
            throw error::key::RuntimeError("Failed to load private key from " + sink.source());
        }
        // std::cout << "Loaded private key " << new_key << std::endl;
        _handle.reset(new_key);
    }

    // Save private key to IoSink
    void save(IoSink& sink) const override {
        int ret = PEM_write_bio_PrivateKey(sink.handle(), checked(),
                                         nullptr, nullptr, 0, 0, nullptr);
        if (ret == 0) {
            throw error::key::RuntimeError("Failed to save private key to " + sink.source());
        }
    }

    /**
     * @brief Loads a PEM-encoded private key from a file.
     *
     * @param filename Path of the PEM file.
     * @param password Passphrase for an encrypted key, or nullptr.
     *
     * @return The loaded private key (never nullptr).
     *
     * @throws `error::iosink::RuntimeError` if the file cannot be opened.
     * @throws `error::key::RuntimeError` if the file does not contain a valid private key,
     * or the password is wrong.
     */
    static std::unique_ptr<PrivateKey> from_file(const std::string& filename,
                                                const char* password = nullptr) {
        FileSink sink;
        sink.open(filename, "r");
        return std::make_unique<PrivateKey>(sink, password);
    }

    /**
     * @brief Loads a PEM-encoded private key from memory.
     *
     * @param pem_data The PEM data.
     * @param password Passphrase for an encrypted key, or nullptr.
     *
     * @return The loaded private key (never nullptr).
     *
     * @throws `error::iosink::InvalidArgumentError` if `pem_data` is empty or too large.
     * @throws `error::key::RuntimeError` if `pem_data` is not a valid private key,
     * or the password is wrong.
     */
    static std::unique_ptr<PrivateKey> from_memory(const std::string& pem_data,
                                                 const char* password = nullptr) {
        if (pem_data.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
            throw error::iosink::InvalidArgumentError("PEM data is too large");
        }
        MemorySink sink;
        sink.open_ro(pem_data.data(), static_cast<int>(pem_data.size()));
        return std::make_unique<PrivateKey>(sink, password);
    }
};

} // namespace sslpkix