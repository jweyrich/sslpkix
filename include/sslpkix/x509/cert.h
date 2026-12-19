#pragma once

#include "sslpkix/bio_wrapper.h"
#include "sslpkix/x509/digest.h"
#include "sslpkix/x509/key.h"
#include "sslpkix/x509/cert_name.h"
#include "sslpkix/exception.h"
#include <cstddef>
#include <cstdint>
#include <cstring> // For std::memcmp
#include <limits>
#include <memory> // For std::unique_ptr and std::move
#include <string>
#include <vector>
#include <openssl/bn.h>
#include <openssl/x509v3.h> // For X509V3_CTX
#include <openssl/err.h>

namespace sslpkix {

namespace detail {
time_t asn1_time_to_time_t(const ASN1_TIME* time);
} // namespace detail

namespace error {
namespace cert {
using BadAllocError = exception::BadAllocError;
using RuntimeError = exception::RuntimeError;
using InvalidArgumentError = exception::InvalidArgumentError;
using LogicError = exception::LogicError;
using OverflowError = exception::OverflowError;
} // namespace cert
} // namespace error

class Certificate {
public:
    // Custom deleter for OpenSSL X509
    struct Deleter {
        void operator()(X509* ptr) const noexcept {
            if (ptr) {
                X509_free(ptr);
            }
        }
    };

    using handle_type = X509;
    using handle_ptr = std::unique_ptr<handle_type, Deleter>;

    enum class Version : int {
        v1 = X509_VERSION_1,
        v2 = X509_VERSION_2,
        v3 = X509_VERSION_3,
        invalid = -1
    };

public:
    // Default constructor - creates a new certificate
    Certificate() {
        ERR_clear_error();
        auto* new_cert = X509_new();
        if (!new_cert) {
            throw error::cert::BadAllocError("Failed to create new X509");
        }
        _handle.reset(new_cert);
    }

    /**
     * @brief Wraps an existing X509. Its reference count is incremented, so the caller keeps
     * its own reference and must still free it. The returned certificate shares the X509 with
     * the caller: changes made through either are visible to both. Copy the result to get an
     * independent certificate.
     *
     * @throws `error::cert::InvalidArgumentError` if `handle` is null.
     * @throws `error::cert::RuntimeError` if the reference count cannot be incremented.
     */
    static Certificate wrap(handle_type* handle) {
        if (!handle) {
            throw error::cert::InvalidArgumentError("Certificate handle cannot be null");
        }
        ERR_clear_error();
        if (X509_up_ref(handle) != 1) {
            throw error::cert::RuntimeError("Failed to increment reference count of the certificate");
        }
        return Certificate(handle_ptr(handle));
    }

    /**
     * @brief Reads a PEM-encoded certificate from memory. When `pem_data` holds more than
     * one certificate, this reads the first.
     *
     * @throws `error::iosink::InvalidArgumentError` if `pem_data` is empty or too large.
     * @throws `error::cert::RuntimeError` if `pem_data` is not a valid PEM certificate.
     */
    static Certificate from_memory(const std::string& pem_data) {
        MemorySink sink;
        detail::open_memory_sink(sink, pem_data);
        Certificate cert;
        cert.load(sink);
        return cert;
    }

    /**
     * @brief Decodes a DER-encoded certificate. The certificate must take up all `length` bytes.
     *
     * @throws `error::cert::InvalidArgumentError` if `der` is null or `length` is not positive.
     * @throws `error::cert::RuntimeError` if `der` is not a valid DER certificate, or has bytes after it.
     */
    static Certificate from_der(const unsigned char* der, long length) {
        if (!der || length <= 0) {
            throw error::cert::InvalidArgumentError("DER data cannot be empty");
        }
        const unsigned char* p = der;
        ERR_clear_error();
        handle_ptr cert(d2i_X509(nullptr, &p, length));
        if (!cert) {
            throw error::cert::RuntimeError("Failed to decode DER certificate");
        }
        if (p != der + length) {
            throw error::cert::RuntimeError("Unexpected data after the DER certificate");
        }
        return Certificate(std::move(cert));
    }

    /**
     * @brief Decodes a DER-encoded certificate. The certificate must take up the whole vector.
     *
     * @throws `error::cert::InvalidArgumentError` if `der` is empty or too large.
     * @throws `error::cert::RuntimeError` if `der` is not a valid DER certificate, or has bytes after it.
     */
    static Certificate from_der(const std::vector<unsigned char>& der) {
        return from_der(der.data(), detail::der_length(der));
    }

    /**
     * @brief Copy constructor. Makes a deep copy of the certificate.
     *
     * Any certificate can be copied, including one that is incomplete or unsigned.
     * Use `has_required_fields()` to check whether a certificate is complete.
     *
     * A signed certificate is copied with `X509_dup`. `X509_dup` works by DER-encoding the
     * certificate, which fails for an unsigned one (its signature algorithm is empty), so an
     * unsigned certificate is copied field by field instead. See `duplicate_unsigned()`.
     *
     * @throws `error::cert::InvalidArgumentError` if `other` has a null handle (for example, after a move).
     * @throws `error::cert::RuntimeError` if the duplication fails.
     */
    Certificate(const Certificate& other) {
        if (!other.has_handle()) {
            throw error::cert::InvalidArgumentError("Certificate handle cannot be null");
        }
        ERR_clear_error();
        if (other.is_signed()) {
            auto* duplicated = X509_dup(other._handle.get());
            if (!duplicated) {
                throw error::cert::RuntimeError("Failed to duplicate certificate");
            }
            _handle.reset(duplicated);
        } else {
            _handle.reset(duplicate_unsigned(other._handle.get()));
        }
    }

    // Move constructor
    Certificate(Certificate&& other) noexcept = default;

    // Copy assignment
    Certificate& operator=(const Certificate& other) {
        if (this != &other) {
            Certificate temp(other);
            *this = std::move(temp);
        }
        return *this;
    }

    // Move assignment
    Certificate& operator=(Certificate&& other) noexcept = default;

    // Destructor
    virtual ~Certificate() = default;

    // Get raw handle (const version preferred)
    const handle_type* handle() const noexcept {
        return _handle.get();
    }

    // Get raw handle (non-const for OpenSSL functions that need it)
    inline handle_type* handle() noexcept {
        return _handle.get();
    }

    // Check if certificate is valid/loaded
    inline bool has_handle() const noexcept {
        return _handle.get() != nullptr;
    }

    // Explicit bool conversion
    explicit operator bool() const noexcept {
        return has_handle();
    }

    /**
     * @brief Checks whether the certificate has every required field: serial, validity, subject
     * and issuer with a CN, public key and signature. Copying a certificate does not depend on it.
     *
     * This is a query: it leaves the OpenSSL error queue as it was.
     */
    bool has_required_fields() const noexcept {
        if (!_handle) {
            return false;
        }

        // Reading a field can queue an OpenSSL error, for example when the public key cannot be
        // decoded. Drop such errors on every return.
        struct ErrorMark {
            ErrorMark() { ERR_set_mark(); }
            ~ErrorMark() { ERR_pop_to_mark(); }
        } error_mark;

        // The version field of certificates, certificate requests and CRLs has a DEFAULT value of v1(0) meaning the field should be omitted for version 1.
        // Check that a serial is present, whatever its size. ASN1_INTEGER_get cannot be used here,
        // because it returns -1 for any serial wider than a long, such as the 128-bit serials public CAs issue.
        const ASN1_INTEGER* serial_number = X509_get0_serialNumber(_handle.get());
        if (!serial_number || ASN1_STRING_length(serial_number) <= 0) {
            return false;
        }

        const ASN1_TIME* not_before = X509_get0_notBefore(_handle.get());
        time_t not_before_time = detail::asn1_time_to_time_t(not_before);
        if (not_before_time == -1) {
            return false;
        }

        const ASN1_TIME* not_after = X509_get0_notAfter(_handle.get());
        time_t not_after_time = detail::asn1_time_to_time_t(not_after);
        if (not_after_time == -1) {
            return false;
        }

        const X509_NAME* subject = X509_get_subject_name(_handle.get());
        int subject_common_name = X509_NAME_get_index_by_NID(subject, NID_commonName, -1);
        if (subject_common_name == -1) {
            return false;
        }

        const X509_NAME* issuer = X509_get_issuer_name(_handle.get());
        int issuer_common_name = X509_NAME_get_index_by_NID(issuer, NID_commonName, -1);
        if (issuer_common_name == -1) {
            return false;
        }

        // NOTE: X509_get0_pubkey does not increment the reference count of the returned EVP_PKEY.
        EVP_PKEY* pubkey = X509_get0_pubkey(_handle.get());
        if (!pubkey) {
            return false;
        }

        // Check if the certificate has a valid signature
        if (!is_signed()) {
            return false;
        }

        return true;
    }

    /**
     * @throws `error::cert::LogicError` if the certificate handle is null.
     */
    bool is_signed() const {
        const X509* x509 = checked();
        // Check if the signature algorithm is set
        const X509_ALGOR* alg = X509_get0_tbs_sigalg(x509);
        if (!alg || OBJ_obj2nid(alg->algorithm) == NID_undef)
            return false;

        // Check if the actual signature value exists
        const ASN1_BIT_STRING* sig = nullptr;
        X509_get0_signature(&sig, nullptr, x509);
        if (!sig || sig->length == 0)
            return false;

        return true;
    }

    /**
     * @brief Checks if the certificate is self-signed.
     * @note For success the issuer and subject names must match, the components of the authority key identifier (if present)
     * must match the subject key identifier etc. The signature itself is actually verified only if verify_signature is 1, as
     * for explicitly trusted certificates this verification is not worth the effort.
     * @throws `error::cert::LogicError` if the certificate handle is null.
     */
    bool is_self_signed() const {
        return X509_self_signed(checked(), 1) == 1;
    }

    void set_version(Version version) {
        auto* x509 = checked();
        if (version == Version::invalid) {
            throw error::cert::InvalidArgumentError("Invalid certificate version");
        }

        long version_long = static_cast<long>(version);
        ERR_clear_error();
        int ret = X509_set_version(x509, version_long);
        if (ret == 0) {
            throw error::cert::RuntimeError("Failed to set certificate version to " + std::to_string(version_long));
        }
    }

    Version version() const {
        auto version = X509_get_version(checked());
        return static_cast<Version>(version);
    }

    void set_serial(int64_t serial) {
        auto* x509 = checked();

        ERR_clear_error();
        ASN1_INTEGER* serial_number = X509_get_serialNumber(x509);
        if (ASN1_INTEGER_set_int64(serial_number, serial) != 1) {
            throw error::cert::RuntimeError("Failed to set certificate serial number");
        }
    }

    /**
     * Set the serial number from an unsigned big-endian byte string, such as the
     * 64-bit or wider random serials that public CAs must issue. Leading zero bytes
     * are dropped.
     */
    void set_serial_bytes(const std::vector<uint8_t>& big_endian) {
        auto* x509 = checked();
        if (big_endian.empty()) {
            throw error::cert::InvalidArgumentError("Certificate serial number cannot be empty");
        }
        if (big_endian.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
            throw error::cert::InvalidArgumentError("Certificate serial number is too long");
        }

        ERR_clear_error();
        std::unique_ptr<BIGNUM, decltype(&BN_free)> bn(
            BN_bin2bn(big_endian.data(), static_cast<int>(big_endian.size()), nullptr), BN_free);
        if (!bn) {
            throw error::cert::RuntimeError("Failed to convert certificate serial number");
        }
        if (!BN_to_ASN1_INTEGER(bn.get(), X509_get_serialNumber(x509))) {
            throw error::cert::RuntimeError("Failed to set certificate serial number");
        }
    }

    /**
     * Return the serial number. Throws OverflowError if it does not fit in an
     * int64_t, as with the 128-bit serials public CAs issue: use serial_hex() for those.
     */
    int64_t serial() const {
        auto* x509 = checked();

        ERR_clear_error();
        int64_t serial = 0;
        if (ASN1_INTEGER_get_int64(&serial, X509_get0_serialNumber(x509)) != 1) {
            throw error::cert::OverflowError("Certificate serial number does not fit in an int64_t");
        }
        return serial;
    }

    /**
     * Return the serial number of any size as uppercase hexadecimal, with a leading
     * '-' if it is negative, for example "9A3B00112233445566778899AABBCCDD".
     */
    std::string serial_hex() const {
        auto* x509 = checked();

        ERR_clear_error();
        std::unique_ptr<BIGNUM, decltype(&BN_free)> bn(
            ASN1_INTEGER_to_BN(X509_get0_serialNumber(x509), nullptr), BN_free);
        if (!bn) {
            throw error::cert::RuntimeError("Failed to convert certificate serial number");
        }
        std::unique_ptr<char, void (*)(char*)> hex(
            BN_bn2hex(bn.get()), [](char* p) { OPENSSL_free(p); });
        if (!hex) {
            throw error::cert::RuntimeError("Failed to convert certificate serial number to hex");
        }
        return std::string(hex.get());
    }

    void set_valid_since(int days) {
        auto* x509 = checked();

        ERR_clear_error();
        ASN1_TIME* not_before = X509_getm_notBefore(x509);
        ASN1_TIME* result = X509_gmtime_adj(not_before, static_cast<long>(60) * 60 * 24 * days);
        if (!result) {
            throw error::cert::RuntimeError("Failed to set certificate valid since");
        }
    }

    void set_valid_until(int days) {
        auto* x509 = checked();

        ERR_clear_error();
        ASN1_TIME* not_after = X509_getm_notAfter(x509);
        ASN1_TIME* result = X509_gmtime_adj(not_after, static_cast<long>(60) * 60 * 24 * days);
        if (!result) {
            throw error::cert::RuntimeError("Failed to set certificate valid until");
        }
    }

    /**
     * @brief Sets the certificate's public key. Only the public part of `key` is used:
     * `X509_set_pubkey` encodes it into the certificate, so `key` does not need to outlive it.
     *
     * @throws error::cert::LogicError if the certificate handle is null.
     * @throws error::cert::InvalidArgumentError if `key` was moved from.
     * @throws error::cert::RuntimeError if setting the public key fails.
     */
    void set_pubkey(const PublicKey& key) {
        auto* x509 = checked();
        if (!key.has_handle()) {
            throw error::cert::InvalidArgumentError("Invalid key");
        }

        ERR_clear_error();
        if (X509_set_pubkey(x509, key.handle()) == 0) {
            throw error::cert::RuntimeError("Failed to set public key");
        }
    }

    /**
     * @brief Returns the certificate's public key.
     *
     * @throws error::cert::LogicError if the certificate handle is null.
     * @throws error::cert::RuntimeError if the certificate has no public key, or it cannot be decoded.
     */
    PublicKey pubkey() const {
        return detail::decode_spki(X509_get_X509_PUBKEY(checked()));
    }

    void sign(const PrivateKey& key, Digest::type_e digest = Digest::TYPE_SHA256) {
        auto* x509 = checked();
        if (!key.has_handle()) {
            throw error::cert::InvalidArgumentError("Invalid key");
        }
        if (!key.can_sign()) {
            throw error::cert::InvalidArgumentError("Key cannot sign");
        }

        ERR_clear_error();
        const auto key_algorithm = key.algorithm();
        if (key_algorithm == KeyType::UNKNOWN) {
            throw error::cert::RuntimeError("Key algorithm is unknown");
        }

        // Ed25519 and Ed448 keys take no digest; `digest` is ignored for them.
        const auto md = Digest::for_signing(key_algorithm, digest);
        if (!md && Digest::key_accepts_digest(key_algorithm)) {
            throw error::cert::InvalidArgumentError("Invalid digest type");
        }

        if (!X509_sign(x509, key.handle(), md)) {
            throw error::cert::RuntimeError("Failed to sign certificate");
        }
    }

    /**
     * Add an extension to a self-issued certificate.
     *
     * Extensions that read issuer data, such as authorityKeyIdentifier or
     * issuerAltName=issuer:copy, take it from this certificate. Use the
     * overload that takes an issuer for a certificate issued by a CA.
     */
    void add_extension(int nid, const char* value) {
        auto* x509 = checked();
        add_extension_from_issuer(x509, nid, value, x509);
    }

    /**
     * Add an extension to a certificate issued by `issuer`.
     *
     * Extensions that read issuer data, such as authorityKeyIdentifier or
     * issuerAltName=issuer:copy, take it from `issuer`. This does not set the
     * issuer name: call set_issuer() for that.
     */
    void add_extension(int nid, const char* value, const Certificate& issuer) {
        auto* x509 = checked();
        if (!issuer._handle) {
            throw error::cert::InvalidArgumentError("Issuer certificate handle cannot be null");
        }
        add_extension_from_issuer(x509, nid, value, issuer._handle.get());
    }

    void add_extension(X509_EXTENSION* ext) {
        auto* x509 = checked();
        if (!ext) {
            throw error::cert::InvalidArgumentError("Extension cannot be null");
        }

        ERR_clear_error();
        if (X509_add_ext(x509, ext, -1) == 0) {
            throw error::cert::RuntimeError("Failed to add extension");
        }
    }

    void set_subject(const CertificateName& subject) {
        auto* x509 = checked();
        if (!subject.has_handle()) {
            throw error::cert::InvalidArgumentError("Invalid subject");
        }

        ERR_clear_error();
        if (X509_set_subject_name(x509, subject.handle()) == 0) {
            throw error::cert::RuntimeError("Failed to set subject name");
        }
    }

    /**
     * @brief Returns a copy of the subject name.
     */
    CertificateName subject() const {
        auto subject = X509_get_subject_name(checked());
        if (!subject) {
            throw error::cert::RuntimeError("Failed to get subject name");
        }
        return CertificateName::copy_of(subject);
    }

    void set_issuer(const CertificateName& issuer) {
        auto* x509 = checked();
        if (!issuer.has_handle()) {
            throw error::cert::InvalidArgumentError("Invalid issuer");
        }

        ERR_clear_error();
        if (X509_set_issuer_name(x509, issuer.handle()) == 0) {
            throw error::cert::RuntimeError("Failed to set issuer name");
        }
    }

    /**
     * @brief Returns a copy of the issuer name.
     */
    CertificateName issuer() const {
        auto issuer = X509_get_issuer_name(checked());
        if (!issuer) {
            throw error::cert::RuntimeError("Failed to get issuer name");
        }
        return CertificateName::copy_of(issuer);
    }

    bool verify_signature(const PublicKey& key) const {
        auto* x509 = checked();
        if (!key.has_handle()) {
            throw error::cert::InvalidArgumentError("Invalid key");
        }
        return X509_verify(x509, key.handle()) == 1;
    }

    /**
     * @brief Checks whether `key` is the private key for the certificate's public key.
     * @note It compares the public key in the certificate with the public part of `key`.
     */
    bool matches_private_key(const PrivateKey& key) const {
        auto* x509 = checked();
        if (!key.has_handle()) {
            throw error::cert::InvalidArgumentError("Invalid key");
        }

        EVP_PKEY* this_pkey = X509_get0_pubkey(x509);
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
            default: throw error::cert::RuntimeError("Unexpected result from EVP_PKEY_eq");
        }
    }

    /**
     * @throws `error::cert::LogicError` if the certificate handle is null.
     */
    bool print_ex(BIO* bio, int name_fmt_flags = XN_FLAG_COMPAT, int cert_print_flags = X509_FLAG_COMPAT) const {
        return X509_print_ex(bio, checked(), name_fmt_flags, cert_print_flags) == 1;
    }

    /**
     * @return false if the output BIO cannot be created or printing fails.
     * @throws `error::cert::LogicError` if the certificate handle is null.
     */
    bool print(FILE* stream = stdout) const {
        auto bio_out = BioWrapper(BIO_new_fp(stream, BIO_NOCLOSE));
        if (!bio_out) {
            return false;
        }
        return print_ex(bio_out.get());
    }

    virtual void load(IoSink& sink) {
        if (!sink.is_open()) {
            throw error::cert::InvalidArgumentError("IoSink is not open");
        }

        ERR_clear_error();
        auto* cert = PEM_read_bio_X509(sink.handle(), nullptr, detail::pem_password_no_prompt, nullptr);
        if (!cert) {
            throw error::cert::RuntimeError("Failed to load certificate from: " + sink.source());
        }

        _handle.reset(cert);
    }

    virtual void save(IoSink& sink) const {
        auto* x509 = checked();
        if (!sink.is_open()) {
            throw error::cert::InvalidArgumentError("IoSink is not open");
        }

        // Write only the PEM encoding, so the output is a valid PEM file. print_ex() provides the text dump.
        ERR_clear_error();
        if (!PEM_write_bio_X509(sink.handle(), x509)) {
            throw error::cert::RuntimeError("Failed to save certificate to: " + sink.source());
        }
    }

    /**
     * @brief Returns the certificate in PEM format: what `save` writes.
     *
     * @throws `error::cert::LogicError` if the certificate handle is null.
     * @throws `error::cert::RuntimeError` if the certificate cannot be written, for example because it is unsigned.
     */
    std::string to_pem() const {
        return detail::write_to_string([this](IoSink& sink) { save(sink); });
    }

    /**
     * @brief Returns the certificate in DER format.
     *
     * @throws `error::cert::LogicError` if the certificate handle is null.
     * @throws `error::cert::RuntimeError` if the certificate cannot be encoded, for example because it is unsigned.
     */
    std::vector<unsigned char> to_der() const {
        const X509* x509 = checked();
        ERR_clear_error();
        std::vector<unsigned char> der = detail::encode_der(i2d_X509, x509);
        if (der.empty()) {
            throw error::cert::RuntimeError("Failed to encode certificate");
        }
        return der;
    }

    /**
     * @brief Two certificates are equal when every field has the same value, signed or not.
     *
     * Names are compared byte for byte, so names that differ only in case are not equal.
     * `X509_cmp` is not used. It compares a SHA-1 hash that OpenSSL computes the first time
     * it needs it and never updates. The hash cannot be computed for an unsigned certificate,
     * so `X509_cmp` finds any two unsigned certificates equal. Two certificates compared
     * before signing still compare equal after it, and a certificate changed after a
     * comparison keeps its old hash.
     */
    friend bool operator==(const Certificate& lhs, const Certificate& rhs) noexcept {
        if (!lhs._handle && !rhs._handle) return true;
        if (!lhs._handle || !rhs._handle) return false;
        if (lhs._handle == rhs._handle) return true;
        return same_fields(lhs._handle.get(), rhs._handle.get());
    }

    friend bool operator!=(const Certificate& lhs, const Certificate& rhs) {
        return !(lhs == rhs);
    }

    // Swap function for copy-and-swap idiom
    friend void swap(Certificate& a, Certificate& b) noexcept {
        using std::swap;
        swap(a._handle, b._handle);
    }

private:
    /**
     * @brief Takes ownership of `handle`, which must not be null.
     */
    explicit Certificate(handle_ptr handle) noexcept : _handle(std::move(handle)) {}

    /**
     * @brief Returns the handle, for methods that cannot work without one.
     * A certificate has a null handle after it is moved from.
     *
     * @throws `error::cert::LogicError` if the certificate handle is null.
     */
    handle_type* checked() const {
        if (!_handle) {
            throw error::cert::LogicError("Certificate handle is null");
        }
        return _handle.get();
    }

    /**
     * @brief Compares every field of two certificates: those of the TBSCertificate, the
     * signature algorithm and the signature. It reads the fields, never a cached encoding
     * or hash, so it is right for unsigned certificates and for ones changed after signing.
     *
     * This is a query: it leaves the OpenSSL error queue as it was.
     */
    static bool same_fields(const handle_type* a, const handle_type* b) noexcept {
        // Encoding a name can queue an OpenSSL error. Drop such errors on every return.
        struct ErrorMark {
            ErrorMark() { ERR_set_mark(); }
            ~ErrorMark() { ERR_pop_to_mark(); }
        } error_mark;

        // ASN1_STRING_cmp and X509_ALGOR_cmp do not accept null.
        auto same_string = [](const ASN1_STRING* x, const ASN1_STRING* y) {
            if (!x || !y) return x == y;
            return ASN1_STRING_cmp(x, y) == 0;
        };
        auto same_algorithm = [](const X509_ALGOR* x, const X509_ALGOR* y) {
            if (!x || !y) return x == y;
            return X509_ALGOR_cmp(x, y) == 0;
        };
        auto same_bytes = [](const unsigned char* x, size_t x_len, const unsigned char* y, size_t y_len) {
            return x_len == y_len && (x_len == 0 || std::memcmp(x, y, x_len) == 0);
        };
        // X509_NAME_cmp ignores case in some attributes, so compare the DER encodings instead.
        // X509_NAME_get0_der encodes the name again if it has changed.
        auto same_name = [&](const X509_NAME* x, const X509_NAME* y) {
            const unsigned char* x_der = nullptr;
            const unsigned char* y_der = nullptr;
            size_t x_len = 0;
            size_t y_len = 0;
            if (X509_NAME_get0_der(x, &x_der, &x_len) != 1 || X509_NAME_get0_der(y, &y_der, &y_len) != 1) {
                return false;
            }
            return same_bytes(x_der, x_len, y_der, y_len);
        };
        auto same_pubkey = [&](const X509_PUBKEY* x, const X509_PUBKEY* y) {
            if (!x || !y) return x == y;
            const unsigned char* x_bits = nullptr;
            const unsigned char* y_bits = nullptr;
            int x_len = 0;
            int y_len = 0;
            X509_ALGOR* x_alg = nullptr;
            X509_ALGOR* y_alg = nullptr;
            if (X509_PUBKEY_get0_param(nullptr, &x_bits, &x_len, &x_alg, x) != 1 ||
                X509_PUBKEY_get0_param(nullptr, &y_bits, &y_len, &y_alg, y) != 1) {
                return false;
            }
            return same_algorithm(x_alg, y_alg) &&
                   same_bytes(x_bits, static_cast<size_t>(x_len), y_bits, static_cast<size_t>(y_len));
        };

        if (X509_get_version(a) != X509_get_version(b) ||
            !same_string(X509_get0_serialNumber(a), X509_get0_serialNumber(b)) ||
            !same_algorithm(X509_get0_tbs_sigalg(a), X509_get0_tbs_sigalg(b)) ||
            !same_name(X509_get_issuer_name(a), X509_get_issuer_name(b)) ||
            !same_string(X509_get0_notBefore(a), X509_get0_notBefore(b)) ||
            !same_string(X509_get0_notAfter(a), X509_get0_notAfter(b)) ||
            !same_name(X509_get_subject_name(a), X509_get_subject_name(b)) ||
            !same_pubkey(X509_get_X509_PUBKEY(a), X509_get_X509_PUBKEY(b))) {
            return false;
        }

        const ASN1_BIT_STRING* a_issuer_uid = nullptr;
        const ASN1_BIT_STRING* a_subject_uid = nullptr;
        const ASN1_BIT_STRING* b_issuer_uid = nullptr;
        const ASN1_BIT_STRING* b_subject_uid = nullptr;
        X509_get0_uids(a, &a_issuer_uid, &a_subject_uid);
        X509_get0_uids(b, &b_issuer_uid, &b_subject_uid);
        if (!same_string(a_issuer_uid, b_issuer_uid) || !same_string(a_subject_uid, b_subject_uid)) {
            return false;
        }

        const int ext_count = X509_get_ext_count(a);
        if (ext_count != X509_get_ext_count(b)) {
            return false;
        }
        for (int i = 0; i < ext_count; ++i) {
            // X509_get_ext returns a const pointer from OpenSSL 4 on, and a mutable one before.
            auto* a_ext = X509_get_ext(a, i);
            auto* b_ext = X509_get_ext(b, i);
            if (!a_ext || !b_ext) {
                return false;
            }
            if (OBJ_cmp(X509_EXTENSION_get_object(a_ext), X509_EXTENSION_get_object(b_ext)) != 0 ||
                X509_EXTENSION_get_critical(a_ext) != X509_EXTENSION_get_critical(b_ext) ||
                !same_string(X509_EXTENSION_get_data(a_ext), X509_EXTENSION_get_data(b_ext))) {
                return false;
            }
        }

        const ASN1_BIT_STRING* a_signature = nullptr;
        const ASN1_BIT_STRING* b_signature = nullptr;
        const X509_ALGOR* a_signature_alg = nullptr;
        const X509_ALGOR* b_signature_alg = nullptr;
        X509_get0_signature(&a_signature, &a_signature_alg, a);
        X509_get0_signature(&b_signature, &b_signature_alg, b);
        return same_algorithm(a_signature_alg, b_signature_alg) && same_string(a_signature, b_signature);
    }

    /**
     * @brief Copies an unsigned certificate field by field.
     *
     * `X509_dup` cannot copy an unsigned certificate, because it DER-encodes the
     * certificate and an empty signature algorithm (or an empty serial) cannot be
     * encoded. This copies every field of the TBSCertificate that the library can set:
     * version, serial, issuer, subject, validity, public key and extensions. There is
     * no signature to copy.
     *
     * @throws `error::cert::BadAllocError` if a new X509 cannot be created.
     * @throws `error::cert::RuntimeError` if a field cannot be copied, or if the
     * certificate has an issuerUniqueID or subjectUniqueID, which OpenSSL cannot set.
     */
    static handle_type* duplicate_unsigned(const handle_type* src) {
        handle_ptr dst(X509_new(), Deleter());
        if (!dst) {
            throw error::cert::BadAllocError("Failed to create new X509");
        }
        auto fail = [](const std::string& what) {
            throw error::cert::RuntimeError("Failed to duplicate certificate: " + what);
        };

        const ASN1_BIT_STRING* issuer_uid = nullptr;
        const ASN1_BIT_STRING* subject_uid = nullptr;
        X509_get0_uids(src, &issuer_uid, &subject_uid);
        if (issuer_uid || subject_uid) {
            fail("cannot copy issuerUniqueID or subjectUniqueID of an unsigned certificate");
        }

        if (X509_set_version(dst.get(), X509_get_version(src)) != 1) {
            fail("version");
        }
        // X509_set_serialNumber takes a non-const pointer, but only reads from it.
        if (X509_set_serialNumber(dst.get(), const_cast<ASN1_INTEGER*>(X509_get0_serialNumber(src))) != 1) {
            fail("serialNumber");
        }
        if (X509_set_issuer_name(dst.get(), X509_get_issuer_name(src)) != 1) {
            fail("issuer");
        }
        if (X509_set_subject_name(dst.get(), X509_get_subject_name(src)) != 1) {
            fail("subject");
        }
        const ASN1_TIME* not_before = X509_get0_notBefore(src);
        if (not_before && X509_set1_notBefore(dst.get(), not_before) != 1) {
            fail("notBefore");
        }
        const ASN1_TIME* not_after = X509_get0_notAfter(src);
        if (not_after && X509_set1_notAfter(dst.get(), not_after) != 1) {
            fail("notAfter");
        }

        // A certificate without a public key is valid here. X509_get0_pubkey then
        // returns null and may queue an error, which the mark discards.
        ERR_set_mark();
        EVP_PKEY* pubkey = X509_get0_pubkey(src);
        ERR_pop_to_mark();
        if (pubkey) {
            if (X509_set_pubkey(dst.get(), pubkey) != 1) {
                fail("public key");
            }
        } else {
            ASN1_OBJECT* key_alg = nullptr;
            X509_PUBKEY_get0_param(&key_alg, nullptr, nullptr, nullptr, X509_get_X509_PUBKEY(src));
            if (key_alg && OBJ_obj2nid(key_alg) != NID_undef) {
                fail("public key cannot be decoded");
            }
        }

        const int ext_count = X509_get_ext_count(src);
        for (int i = 0; i < ext_count; ++i) {
            if (X509_add_ext(dst.get(), X509_get_ext(src, i), -1) != 1) {
                fail("extension " + std::to_string(i));
            }
        }

        return dst.release();
    }

    void add_extension_from_issuer(X509* subject, int nid, const char* value, X509* issuer) {
        if (!value) {
            throw error::cert::InvalidArgumentError("Extension value cannot be null");
        }

        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, issuer, subject, nullptr, nullptr, 0);

        ERR_clear_error();
        auto* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, const_cast<char*>(value));
        if (!ext) {
            throw error::cert::RuntimeError("Failed to create extension with NID: " + std::to_string(nid));
        }

        // Use RAII for extension cleanup
        std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)>
            ext_guard(ext, &X509_EXTENSION_free);

        if (X509_add_ext(subject, ext, -1) == 0) {
            throw error::cert::RuntimeError("Failed to add extension with NID: " + std::to_string(nid));
        }
    }

    handle_ptr _handle{nullptr, Deleter()};
};

} // namespace sslpkix