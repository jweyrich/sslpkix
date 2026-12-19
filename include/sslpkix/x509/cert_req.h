#pragma once

#include "sslpkix/bio_wrapper.h"
#include "sslpkix/x509/digest.h"
#include "sslpkix/x509/key.h"
#include "sslpkix/x509/cert_name.h"
#include <iostream>
#include <memory> // For std::unique_ptr and std::move
#include <string>
#include <vector>
#include <openssl/x509v3.h> // For X509_REQ
#include <openssl/err.h> // For ERR_clear_error, ERR_set_mark, ERR_pop_to_mark

namespace sslpkix {

namespace error {
namespace cert_req {
using BadAllocError = exception::BadAllocError;
using RuntimeError = exception::RuntimeError;
using InvalidArgumentError = exception::InvalidArgumentError;
using LogicError = exception::LogicError;
} // namespace cert_req
} // namespace error

class CertificateRequest {
public:
    // Custom deleter for OpenSSL X509_REQ
    struct Deleter {
        void operator()(X509_REQ* ptr) const noexcept {
            if (ptr) {
                X509_REQ_free(ptr);
            }
        }
    };

    using handle_type = X509_REQ;
    using unique_ptr_type = std::unique_ptr<handle_type, Deleter>;

    enum class Version : int {
        v1 = X509_REQ_VERSION_1,
        invalid = -1
    };

public:
    // Default constructor - creates a new certificate request
    CertificateRequest()
        : _handle(nullptr, Deleter{}) {
        ERR_clear_error();
        auto* new_handle = X509_REQ_new();
        if (!new_handle) {
            throw error::cert_req::BadAllocError("Failed to create certificate request");
        }

        _handle.reset(new_handle);
    }

    // Constructor that creates an empty/invalid certificate request (for loading from external sources)
    explicit CertificateRequest(std::nullptr_t)
        : _handle(nullptr, Deleter{}) {
    }

    /**
     * @brief Copy constructor. Makes a deep copy of the certificate request.
     *
     * Any request can be copied, including one that is unsigned or has no public key.
     * A request with a null handle (constructed from nullptr, or moved from) copies to
     * another request with a null handle.
     *
     * A request that can be DER-encoded is copied by encoding and decoding it, which
     * keeps a signed request byte for byte. An unsigned request cannot be encoded
     * (its signature algorithm is empty), so it is copied field by field instead.
     * See `duplicate_unsigned()`.
     *
     * @throws `error::cert_req::RuntimeError` if the duplication fails.
     */
    CertificateRequest(const CertificateRequest& other)
        : _handle(nullptr, Deleter{}) {
        if (!other._handle) {
            return;
        }
        ERR_clear_error();
        auto* src = other._handle.get();

        // X509_REQ_dup would do the same, since it also encodes and decodes the request.
        unsigned char* der = nullptr;
        ERR_set_mark();
        const int length = i2d_X509_REQ(src, &der);
        std::unique_ptr<unsigned char, void (*)(unsigned char*)> der_guard(der, [](unsigned char* ptr) { OPENSSL_free(ptr); });
        if (length <= 0) {
            // The request cannot be encoded. The mark discards the encoder's errors.
            ERR_pop_to_mark();
            _handle.reset(duplicate_unsigned(src));
            return;
        }
        ERR_clear_last_mark();

        const unsigned char* p = der;
        auto* duplicated = d2i_X509_REQ(nullptr, &p, length);
        if (!duplicated) {
            throw error::cert_req::RuntimeError("Failed to duplicate certificate request during copy construction");
        }
        _handle.reset(duplicated);
    }

    /**
     * @brief Reads a PEM-encoded certificate request from memory.
     *
     * @throws `error::iosink::InvalidArgumentError` if `pem_data` is empty or too large.
     * @throws `error::cert_req::RuntimeError` if `pem_data` is not a valid PEM certificate request.
     */
    static CertificateRequest from_memory(const std::string& pem_data) {
        MemorySink sink;
        detail::open_memory_sink(sink, pem_data);
        CertificateRequest req(nullptr);
        req.load(sink);
        return req;
    }

    /**
     * @brief Decodes a DER-encoded certificate request. The request must take up all `length` bytes.
     *
     * @throws `error::cert_req::InvalidArgumentError` if `der` is null or `length` is not positive.
     * @throws `error::cert_req::RuntimeError` if `der` is not a valid DER certificate request, or has bytes after it.
     */
    static CertificateRequest from_der(const unsigned char* der, long length) {
        if (!der || length <= 0) {
            throw error::cert_req::InvalidArgumentError("DER data cannot be empty");
        }
        const unsigned char* p = der;
        ERR_clear_error();
        CertificateRequest req(nullptr);
        req._handle.reset(d2i_X509_REQ(nullptr, &p, length));
        if (!req._handle) {
            throw error::cert_req::RuntimeError("Failed to decode DER certificate request");
        }
        if (p != der + length) {
            throw error::cert_req::RuntimeError("Unexpected data after the DER certificate request");
        }
        return req;
    }

    /**
     * @brief Decodes a DER-encoded certificate request. The request must take up the whole vector.
     *
     * @throws `error::cert_req::InvalidArgumentError` if `der` is empty or too large.
     * @throws `error::cert_req::RuntimeError` if `der` is not a valid DER certificate request, or has bytes after it.
     */
    static CertificateRequest from_der(const std::vector<unsigned char>& der) {
        return from_der(der.data(), detail::der_length(der));
    }

    // Move constructor
    CertificateRequest(CertificateRequest&& other) noexcept
        : _handle(std::move(other._handle)) {
    }

    // Copy assignment operator
    CertificateRequest& operator=(const CertificateRequest& other) {
        if (this != &other) {
            CertificateRequest temp(other);
            *this = std::move(temp);
        }
        return *this;
    }

    // Move assignment operator
    CertificateRequest& operator=(CertificateRequest&& other) noexcept {
        if (this != &other) {
            _handle = std::move(other._handle);
        }
        return *this;
    }

    // Destructor (default is fine with RAII)
    ~CertificateRequest() = default;

    // Get raw handle (for C API compatibility)
    inline handle_type* handle() const noexcept {
        return _handle.get();
    }

    inline bool has_handle() const noexcept {
        return _handle.get() != nullptr;
    }

    // Explicit bool conversion
    explicit operator bool() const noexcept {
        return has_handle();
    }

    bool set_version(Version version) {
        auto* req = checked();
        if (version == Version::invalid) {
            throw error::cert_req::InvalidArgumentError("Invalid certificate version");
        }

        long version_long = static_cast<long>(version);
        ERR_clear_error();
        if (X509_REQ_set_version(req, version_long) == 0) {
            throw error::cert_req::RuntimeError("Failed to set version to " + std::to_string(version_long));
        }

        return true;
    }

    Version version() const {
        auto version = X509_REQ_get_version(checked());
        switch (version) {
            case X509_REQ_VERSION_1:
                return Version::v1;
            default:
                return Version::invalid;
        }
    }

    /**
     * @brief Sets the request's public key. Only the public part of `key` is used:
     * `X509_REQ_set_pubkey` encodes it into the request, so `key` does not need to outlive it.
     *
     * @throws error::cert_req::LogicError if the certificate request handle is null.
     * @throws error::cert_req::InvalidArgumentError if `key` was moved from.
     * @throws error::cert_req::RuntimeError if setting the public key fails.
     */
    void set_pubkey(const PublicKey& key) {
        auto* req = checked();
        if (!key.has_handle()) {
            throw error::cert_req::InvalidArgumentError("Invalid key");
        }

        ERR_clear_error();
        if (X509_REQ_set_pubkey(req, key.handle()) == 0) {
            throw error::cert_req::RuntimeError("Failed to set public key");
        }
    }

    /**
     * @brief Returns the request's public key.
     *
     * @throws error::cert_req::LogicError if the certificate request handle is null.
     * @throws error::cert_req::RuntimeError if the request has no public key, or it cannot be decoded.
     */
    PublicKey pubkey() const {
        return detail::decode_spki(X509_REQ_get_X509_PUBKEY(checked()));
    }

    // Sign the certificate request with the private key that matches its public key.
    void sign(const PrivateKey& key, Digest::type_e digest = Digest::TYPE_SHA256) {
        auto* req = checked();
        if (!key.has_handle()) {
            throw error::cert_req::InvalidArgumentError("Invalid key");
        }
        if (!key.can_sign()) {
            throw error::cert_req::InvalidArgumentError("Key cannot sign");
        }

        // Ed25519 and Ed448 keys take no digest; `digest` is ignored for them.
        const auto key_algorithm = key.algorithm();
        const auto md = Digest::for_signing(key_algorithm, digest);
        if (!md && Digest::key_accepts_digest(key_algorithm)) {
            throw error::cert_req::InvalidArgumentError("Invalid digest type");
        }

        ERR_clear_error();
        if (!X509_REQ_sign(req, key.handle(), md)) {
            throw error::cert_req::RuntimeError("Failed to sign certificate request");
        }
    }

    // Add extensions
    void add_extensions(STACK_OF(X509_EXTENSION)* exts) {
        auto* req = checked();

        ERR_clear_error();
        if (X509_REQ_add_extensions(req, exts) == 0) {
            throw error::cert_req::RuntimeError("Failed to add extensions");
        }
    }

    /**
     * @brief Sets the request's subject name. `X509_REQ_set_subject_name` copies `subject`.
     *
     * @throws error::cert_req::LogicError if the certificate request handle is null.
     * @throws error::cert_req::InvalidArgumentError if `subject` was moved from.
     * @throws error::cert_req::RuntimeError if setting the subject name fails.
     */
    void set_subject(const CertificateName& subject) {
        auto* req = checked();
        if (!subject.has_handle()) {
            throw error::cert_req::InvalidArgumentError("Invalid subject");
        }

        ERR_clear_error();
        if (X509_REQ_set_subject_name(req, subject.handle()) == 0) {
            throw error::cert_req::RuntimeError("Failed to set subject name");
        }
    }

    // Returns a copy of the subject name
    CertificateName subject() const {
        auto subject = X509_REQ_get_subject_name(checked());
        if (!subject) {
            throw error::cert_req::RuntimeError("Failed to get subject name");
        }
        return CertificateName::copy_of(subject);
    }

    // Verify signature
    bool verify_signature(const PublicKey& key) const {
        auto* req = checked();
        if (!key.has_handle()) {
            throw error::cert_req::InvalidArgumentError("Invalid key");
        }
        return X509_REQ_verify(req, key.handle()) == 1;
    }

    /**
     * @brief Checks whether `key` is the private key for the request's public key.
     * @note It compares the public key in the certificate request with the public part of `key`.
     */
    bool matches_private_key(const PrivateKey& key) const {
        auto* req = checked();
        if (!key.has_handle()) {
            throw error::cert_req::InvalidArgumentError("Invalid key");
        }

        EVP_PKEY* this_pkey = X509_REQ_get0_pubkey(req);
        EVP_PKEY* provided_pkey = key.handle();

        // EVP_PKEY_eq queues an error when it returns -1 or -2. Those results mean
        // "not equal" here, so drop the error instead of leaving it on the queue.
        ERR_set_mark();
        int result = EVP_PKEY_eq(this_pkey, provided_pkey);
        ERR_pop_to_mark();
        // See https://docs.openssl.org/3.1/man3/EVP_PKEY_eq//#return-values
        switch (result) {
            case 1: return true; // Keys are equal
            case 0: // Keys are different
            case -1: // Key types are different
            case -2: // Comparison is not supported, e.g. empty keys
                return false;
            default: throw error::cert_req::RuntimeError("Unexpected result from EVP_PKEY_eq");
        }
    }

    /**
     * @throws `error::cert_req::LogicError` if the certificate request handle is null.
     */
    bool print_ex(BIO* bio, int name_fmt_flags = XN_FLAG_COMPAT, int cert_skip_flags = X509_FLAG_COMPAT) const {
        return X509_REQ_print_ex(bio, checked(), name_fmt_flags, cert_skip_flags) == 1;
    }

    /**
     * @return false if the output BIO cannot be created or printing fails.
     * @throws `error::cert_req::LogicError` if the certificate request handle is null.
     */
    bool print(FILE* stream = stdout) const {
        auto bio_out = BioWrapper(BIO_new_fp(stream, BIO_NOCLOSE));
        if (!bio_out) {
            return false;
        }
        return print_ex(bio_out.get());
    }

    // Load from IoSink
    virtual void load(IoSink& sink) {
        if (!sink.is_open()) {
            throw error::cert_req::InvalidArgumentError("IoSink is not open");
        }

        ERR_clear_error();
        auto* new_handle = PEM_read_bio_X509_REQ(sink.handle(), nullptr, detail::pem_password_no_prompt, nullptr);
        if (!new_handle) {
            throw error::cert_req::RuntimeError("Failed to load certificate request from " + sink.source());
        }

        _handle.reset(new_handle);
    }

    // Save to IoSink
    virtual void save(IoSink& sink) const {
        auto* req = checked();
        if (!sink.is_open()) {
            throw error::cert_req::InvalidArgumentError("IoSink is not open");
        }

        // Write only the PEM encoding, so the output is a valid PEM file. print_ex() provides the text dump.
        ERR_clear_error();
        if (!PEM_write_bio_X509_REQ(sink.handle(), req)) {
            throw error::cert_req::RuntimeError("Failed to save certificate request to " + sink.source());
        }
    }

    /**
     * @brief Returns the certificate request in PEM format: what `save` writes.
     *
     * @throws `error::cert_req::LogicError` if the certificate request handle is null.
     * @throws `error::cert_req::RuntimeError` if the request cannot be written, for example because it is unsigned.
     */
    std::string to_pem() const {
        return detail::write_to_string([this](IoSink& sink) { save(sink); });
    }

    /**
     * @brief Returns the certificate request in DER format.
     *
     * @throws `error::cert_req::LogicError` if the certificate request handle is null.
     * @throws `error::cert_req::RuntimeError` if the request cannot be encoded, for example because it is unsigned.
     */
    std::vector<unsigned char> to_der() const {
        const X509_REQ* req = checked();
        ERR_clear_error();
        std::vector<unsigned char> der = detail::encode_der(i2d_X509_REQ, req);
        if (der.empty()) {
            throw error::cert_req::RuntimeError("Failed to encode certificate request");
        }
        return der;
    }

private:
    /**
     * @brief Returns the handle, for methods that cannot work without one.
     * A certificate request has a null handle after it is moved from,
     * or when it was constructed from nullptr.
     *
     * @throws `error::cert_req::LogicError` if the certificate request handle is null.
     */
    handle_type* checked() const {
        if (!_handle) {
            throw error::cert_req::LogicError("Certificate request handle is null");
        }
        return _handle.get();
    }

    /**
     * @brief Copies an unsigned certificate request field by field.
     *
     * An unsigned request cannot be DER-encoded, because its signature algorithm is empty.
     * A request that cannot be encoded is always unsigned, since signing encodes the same
     * fields, so there is no signature to copy. This copies every field the library can
     * set: version, subject, public key and attributes, which hold the requested extensions.
     *
     * @throws `error::cert_req::BadAllocError` if a new X509_REQ cannot be created.
     * @throws `error::cert_req::RuntimeError` if a field cannot be copied.
     *
     * `src` is not const because in OpenSSL 3.0 `X509_REQ_get0_pubkey` and
     * `X509_REQ_get_X509_PUBKEY` take a non-const pointer. Both only read from it.
     */
    static handle_type* duplicate_unsigned(handle_type* src) {
        unique_ptr_type dst(X509_REQ_new(), Deleter{});
        if (!dst) {
            throw error::cert_req::BadAllocError("Failed to create certificate request");
        }
        auto fail = [](const std::string& what) {
            throw error::cert_req::RuntimeError("Failed to duplicate certificate request: " + what);
        };

        // A new request has an empty version, for which X509_REQ_get_version returns -1.
        // The copy then keeps an empty version too.
        const long version = X509_REQ_get_version(src);
        if (version >= 0 && X509_REQ_set_version(dst.get(), version) != 1) {
            fail("version");
        }
        if (X509_REQ_set_subject_name(dst.get(), X509_REQ_get_subject_name(src)) != 1) {
            fail("subject");
        }

        // A request without a public key is valid here. X509_REQ_get0_pubkey then
        // returns null and may queue an error, which the mark discards.
        ERR_set_mark();
        EVP_PKEY* pubkey = X509_REQ_get0_pubkey(src);
        ERR_pop_to_mark();
        if (pubkey) {
            if (X509_REQ_set_pubkey(dst.get(), pubkey) != 1) {
                fail("public key");
            }
        } else {
            ASN1_OBJECT* key_alg = nullptr;
            X509_PUBKEY_get0_param(&key_alg, nullptr, nullptr, nullptr, X509_REQ_get_X509_PUBKEY(src));
            if (key_alg && OBJ_obj2nid(key_alg) != NID_undef) {
                fail("public key cannot be decoded");
            }
        }

        const int attr_count = X509_REQ_get_attr_count(src);
        for (int i = 0; i < attr_count; ++i) {
            if (X509_REQ_add1_attr(dst.get(), X509_REQ_get_attr(src, i)) != 1) {
                fail("attribute " + std::to_string(i));
            }
        }

        return dst.release();
    }

    unique_ptr_type _handle;
};

} // namespace sslpkix