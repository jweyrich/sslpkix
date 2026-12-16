#pragma once

#include "sslpkix/bio_wrapper.h"
#include "sslpkix/x509/digest.h"
#include "sslpkix/x509/key.h"
#include "sslpkix/x509/cert_name.h"
#include "sslpkix/exception.h"
#include "sslpkix/resource_ownership.h"
#include <cstddef>
#include <cstdint>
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
    } // cert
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
        auto* new_cert = X509_new();
        if (!new_cert) {
            throw error::cert::BadAllocError("Failed to create new X509");
        }
        _handle.reset(new_cert);
    }

    /**
     * @brief This constructor initializes a Certificate object using an external X509 handle without creating a new certificate.
     *
     * @param external_handle The existing X509 handle to wrap.
     * @param ownership The ownership semantics for the handle. If set to `ResourceOwnership::Transfer`, the Certificate will take ownership of the handle and free it when destroyed.
     *
     * @throws `error::cert::InvalidArgumentError` if the provided handle is null.
     * @throws `error::cert::RuntimeError` if the reference count increment fails when ownership is not transferred.
     */
    explicit Certificate(handle_type* external_handle, const ResourceOwnership ownership) {
        set_external_handle(external_handle, ownership);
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

    bool has_required_fields() const noexcept {
        if (!_handle) {
            return false;
        }

        // Check if the certificate has all the required fields.
        // This is a query only: copying a certificate does not depend on it.
        // The version field of certificates, certificate requests and CRLs has a DEFAULT value of v1(0) meaning the field should be omitted for version 1.
        // Check that a serial is present, whatever its size. ASN1_INTEGER_get cannot be used here,
        // because it returns -1 for any serial wider than a long, such as the 128-bit serials public CAs issue.
        const ASN1_INTEGER* serial_number = X509_get0_serialNumber(_handle.get());
        if (!serial_number || ASN1_STRING_length(serial_number) <= 0) {
            ERR_raise(ERR_LIB_USER, 1);
            ERR_raise_data(ERR_LIB_USER, 2, "Certificate is missing serialNumber");
            return false;
        }

        const ASN1_TIME* not_before = X509_get0_notBefore(_handle.get());
        time_t not_before_time = detail::asn1_time_to_time_t(not_before);
        if (not_before_time == -1) {
            ERR_raise(ERR_LIB_USER, 1);
            ERR_raise_data(ERR_LIB_USER, 2, "Certificate is missing notBefore");
            return false;
        }

        const ASN1_TIME* not_after = X509_get0_notAfter(_handle.get());
        time_t not_after_time = detail::asn1_time_to_time_t(not_after);
        if (not_after_time == -1) {
            ERR_raise(ERR_LIB_USER, 1);
            ERR_raise_data(ERR_LIB_USER, 2, "Certificate is missing notAfter");
            return false;
        }

        const X509_NAME* subject = X509_get_subject_name(_handle.get());
        int subject_common_name = X509_NAME_get_index_by_NID(subject, NID_commonName, -1);
        if (subject_common_name == -1) {
            ERR_raise(ERR_LIB_USER, 1);
            ERR_raise_data(ERR_LIB_USER, 2, "Certificate is missing subject");
            return false;
        }

        const X509_NAME* issuer = X509_get_issuer_name(_handle.get());
        int issuer_common_name = X509_NAME_get_index_by_NID(issuer, NID_commonName, -1);
        if (issuer_common_name == -1) {
            ERR_raise(ERR_LIB_USER, 1);
            ERR_raise_data(ERR_LIB_USER, 2, "Certificate is missing issuer");
            return false;
        }

        // NOTE: X509_get0_pubkey does not increment the reference count of the returned EVP_PKEY.
        EVP_PKEY* pubkey = X509_get0_pubkey(_handle.get());
        if (!pubkey) {
            ERR_raise(ERR_LIB_USER, 1);
            ERR_raise_data(ERR_LIB_USER, 2, "Certificate is missing public key");
            return false;
        }

        // Check if the certificate has a valid signature
        if (!is_signed()) {
            ERR_raise(ERR_LIB_USER, 1);
            ERR_raise_data(ERR_LIB_USER, 2, "Certificate is missing signature");
            return false;
        }

        return true;
    }

    bool is_signed() const noexcept {
        // Check if the signature algorithm is set
        const X509_ALGOR* alg = X509_get0_tbs_sigalg(_handle.get());
        if (!alg || OBJ_obj2nid(alg->algorithm) == NID_undef)
            return false;

        // Check if the actual signature value exists
        const ASN1_BIT_STRING* sig = nullptr;
        X509_get0_signature(&sig, nullptr, _handle.get());
        if (!sig || sig->length == 0)
            return false;

        return true;
    }

    /**
     * @brief Checks if the certificate is self-signed.
     * @note For success the issuer and subject names must match, the components of the authority key identifier (if present)
     * must match the subject key identifier etc. The signature itself is actually verified only if verify_signature is 1, as
     * for explicitly trusted certificates this verification is not worth the effort.
     */
    bool is_self_signed() const noexcept {
        return X509_self_signed(_handle.get(), 1) == 1;
    }

    void set_version(Version version) {
        if (!_handle) {
            throw error::cert::LogicError("Certificate handle is null");
        }
        if (version == Version::invalid) {
            throw error::cert::InvalidArgumentError("Invalid certificate version");
        }

        long version_long = static_cast<long>(version);
        int ret = X509_set_version(_handle.get(), version_long);
        if (ret == 0) {
            throw error::cert::RuntimeError("Failed to set certificate version to " + std::to_string(version_long));
        }
    }

    Version version() const noexcept {
        auto version = X509_get_version(_handle.get());
        return static_cast<Version>(version);
    }

    void set_serial(int64_t serial) {
        if (!_handle) {
            throw error::cert::LogicError("Certificate handle is null");
        }

        ASN1_INTEGER* serial_number = X509_get_serialNumber(_handle.get());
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
        if (!_handle) {
            throw error::cert::LogicError("Certificate handle is null");
        }
        if (big_endian.empty()) {
            throw error::cert::InvalidArgumentError("Certificate serial number cannot be empty");
        }
        if (big_endian.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
            throw error::cert::InvalidArgumentError("Certificate serial number is too long");
        }

        std::unique_ptr<BIGNUM, decltype(&BN_free)> bn(
            BN_bin2bn(big_endian.data(), static_cast<int>(big_endian.size()), nullptr), BN_free);
        if (!bn) {
            throw error::cert::RuntimeError("Failed to convert certificate serial number");
        }
        if (!BN_to_ASN1_INTEGER(bn.get(), X509_get_serialNumber(_handle.get()))) {
            throw error::cert::RuntimeError("Failed to set certificate serial number");
        }
    }

    /**
     * Return the serial number. Throws OverflowError if it does not fit in an
     * int64_t, as with the 128-bit serials public CAs issue: use serial_hex() for those.
     */
    int64_t serial() const {
        if (!_handle) {
            throw error::cert::LogicError("Certificate handle is null");
        }

        int64_t serial = 0;
        if (ASN1_INTEGER_get_int64(&serial, X509_get0_serialNumber(_handle.get())) != 1) {
            throw error::cert::OverflowError("Certificate serial number does not fit in an int64_t");
        }
        return serial;
    }

    /**
     * Return the serial number of any size as uppercase hexadecimal, with a leading
     * '-' if it is negative, for example "9A3B00112233445566778899AABBCCDD".
     */
    std::string serial_hex() const {
        if (!_handle) {
            throw error::cert::LogicError("Certificate handle is null");
        }

        std::unique_ptr<BIGNUM, decltype(&BN_free)> bn(
            ASN1_INTEGER_to_BN(X509_get0_serialNumber(_handle.get()), nullptr), BN_free);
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
        if (!_handle) {
            throw error::cert::LogicError("Certificate handle is null");
        }

        ASN1_TIME* not_before = X509_getm_notBefore(_handle.get());
        ASN1_TIME* result = X509_gmtime_adj(not_before, static_cast<long>(60) * 60 * 24 * days);
        if (!result) {
            throw error::cert::RuntimeError("Failed to set certificate valid since");
        }
    }

    void set_valid_until(int days) {
        if (!_handle) {
            throw error::cert::LogicError("Certificate handle is null");
        }

        ASN1_TIME* not_after = X509_getm_notAfter(_handle.get());
        ASN1_TIME* result = X509_gmtime_adj(not_after, static_cast<long>(60) * 60 * 24 * days);
        if (!result) {
            throw error::cert::RuntimeError("Failed to set certificate valid until");
        }
    }

    /**
     * @brief Set the pubkey object
     *
     * @param key The public key to set for the certificate.
     * @throws error::cert::LogicError if the certificate handle is null.
     * @throws error::cert::InvalidArgumentError if the provided key is invalid.
     * @throws error::cert::RuntimeError if setting the public key fails.
     *
     * @note
     * This method sets the public key for the certificate.
     * It does not duplicate the key or increment its reference count.
     * It is the caller's responsibility to ensure the key remains valid.
     */
    void set_pubkey(const Key& key) {
        if (!_handle) {
            throw error::cert::LogicError("Certificate handle is null");
        }
        if (!key.has_handle()) {
            throw error::cert::InvalidArgumentError("Invalid key");
        }

        // IMPORTANT: This does not duplicate the key or increment its reference count!
        // It is the caller's responsibility to ensure the key remains valid.
        int ret = X509_set_pubkey(_handle.get(), key.handle());
        if (ret == 0) {
            throw error::cert::RuntimeError("Failed to set public key");
        }
    }

    const Key pubkey() const {
        // NOTE: On success, X509_get_pubkey returns the public key as an EVP_PKEY pointer with its reference count incremented.
        auto pubkey = X509_get_pubkey(_handle.get());
        if (!pubkey) {
            throw error::cert::RuntimeError("Failed to get public key");
        }

        return Key(pubkey, ResourceOwnership::Transfer);
    }

    Key pubkey() {
        // NOTE: On success, X509_get_pubkey returns the public key as an EVP_PKEY pointer with its reference count incremented.
        auto pubkey = X509_get_pubkey(_handle.get());
        if (!pubkey) {
            throw error::cert::RuntimeError("Failed to get public key");
        }

        return Key(pubkey, ResourceOwnership::Transfer);
    }

    void sign(const Key& key, Digest::type_e digest = Digest::TYPE_SHA1) {
        if (!_handle) {
            throw error::cert::LogicError("Certificate handle is null");
        }
        if (!key.has_handle()) {
            throw error::cert::InvalidArgumentError("Invalid key");
        }
        if (!key.can_sign()) {
            throw error::cert::InvalidArgumentError("Key cannot sign");
        }

        const auto has_pub = key.has_public_key();
        const auto has_priv = key.has_private_key();
        const bool is_missing_pub_or_priv = !(has_pub || has_priv);
        if (is_missing_pub_or_priv) {
            throw error::cert::RuntimeError("Key is missing public or private part");
        }

        const auto key_algorithm = key.algorithm();
        if (key.algorithm() == KeyType::UNKNOWN) {
            throw error::cert::RuntimeError("Key algorithm is unknown");
        }

        // TODO(jweyrich): We probably want the digest logic below to be abstracted away by each key type
        // specifying if it supports a digest choice or not.

        // Digest choice is not allowed for Ed25519 and Ed448 keys as they are deterministic algorithms with a built-in
        // hash (SHA-512 or SHAKE256 respectively).
        const bool digest_choice_allowed = !(key_algorithm == KeyType::ED25519 || key_algorithm == KeyType::ED448);
        const auto md = digest_choice_allowed ? Digest::handle(digest) : nullptr;
        if (digest_choice_allowed && !md) {
            throw error::cert::InvalidArgumentError("Invalid digest type");
        }

        if (!X509_sign(_handle.get(), key.handle(), md)) {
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
        if (!_handle) {
            throw error::cert::LogicError("Certificate handle is null");
        }
        add_extension_from_issuer(nid, value, _handle.get());
    }

    /**
     * Add an extension to a certificate issued by `issuer`.
     *
     * Extensions that read issuer data, such as authorityKeyIdentifier or
     * issuerAltName=issuer:copy, take it from `issuer`. This does not set the
     * issuer name: call set_issuer() for that.
     */
    void add_extension(int nid, const char* value, const Certificate& issuer) {
        if (!_handle) {
            throw error::cert::LogicError("Certificate handle is null");
        }
        if (!issuer._handle) {
            throw error::cert::InvalidArgumentError("Issuer certificate handle cannot be null");
        }
        add_extension_from_issuer(nid, value, issuer._handle.get());
    }

    void add_extension(X509_EXTENSION* ext) {
        if (!_handle) {
            throw error::cert::LogicError("Certificate handle is null");
        }
        if (!ext) {
            throw error::cert::InvalidArgumentError("Extension cannot be null");
        }

        if (X509_add_ext(_handle.get(), ext, -1) == 0) {
            throw error::cert::RuntimeError("Failed to add extension");
        }
    }

    void set_subject(const CertificateName& subject) {
        if (!_handle) {
            throw error::cert::LogicError("Certificate handle is null");
        }
        if (!subject.has_handle()) {
            throw error::cert::InvalidArgumentError("Invalid subject");
        }

        if (X509_set_subject_name(_handle.get(), subject.handle()) == 0) {
            throw error::cert::RuntimeError("Failed to set subject name");
        }
    }

    const CertificateName subject() const {
        auto subject = X509_get_subject_name(_handle.get());
        if (!subject) {
            throw error::cert::RuntimeError("Failed to get subject name");
        }
        // Create a proper copy instead of wrapping external handle
        auto* duplicated = X509_NAME_dup(subject);
        if (!duplicated) {
            throw error::cert::RuntimeError("Failed to duplicate subject name");
        }
        return CertificateName{duplicated, ResourceOwnership::Transfer};
    }

    CertificateName subject() {
        auto subject = X509_get_subject_name(_handle.get());
        if (!subject) {
            throw error::cert::RuntimeError("Failed to get subject name");
        }
        // Create a proper copy instead of wrapping external handle
        auto* duplicated = X509_NAME_dup(subject);
        if (!duplicated) {
            throw error::cert::RuntimeError("Failed to duplicate subject name");
        }
        return CertificateName{duplicated, ResourceOwnership::Transfer};
    }

    void set_issuer(const CertificateName& issuer) {
        if (!_handle) {
            throw error::cert::LogicError("Certificate handle is null");
        }
        if (!issuer.has_handle()) {
            throw error::cert::InvalidArgumentError("Invalid issuer");
        }

        if (X509_set_issuer_name(_handle.get(), issuer.handle()) == 0) {
            throw error::cert::RuntimeError("Failed to set issuer name");
        }
    }

    const CertificateName issuer() const {
        auto issuer = X509_get_issuer_name(_handle.get());
        if (!issuer) {
            throw error::cert::RuntimeError("Failed to get issuer name");
        }
        // Create a proper copy instead of wrapping external handle
        auto* duplicated = X509_NAME_dup(issuer);
        if (!duplicated) {
            throw error::cert::RuntimeError("Failed to duplicate issuer name");
        }
        return CertificateName{duplicated, ResourceOwnership::Transfer};
    }

    CertificateName issuer() {
        auto issuer = X509_get_issuer_name(_handle.get());
        if (!issuer) {
            throw error::cert::RuntimeError("Failed to get issuer name");
        }
        // Create a proper copy instead of wrapping external handle
        auto* duplicated = X509_NAME_dup(issuer);
        if (!duplicated) {
            throw error::cert::RuntimeError("Failed to duplicate issuer name");
        }
        return CertificateName{duplicated, ResourceOwnership::Transfer};
    }

    bool verify_signature(const Key& key) const {
        if (!_handle) {
            throw error::cert::LogicError("Certificate handle is null");
        }
        if (!key.has_handle()) {
            throw error::cert::InvalidArgumentError("Invalid key");
        }
        return X509_verify(_handle.get(), key.handle()) == 1;
    }

    /**
     * @brief Checks if the provided key matches the private key in the certificate.
     * @note It compares the public key in the certificate with the public key in the provided key.
     */
    bool matches_private_key(const Key& key) const {
        if (!_handle) {
            throw error::cert::LogicError("Certificate handle is null");
        }
        if (!key.has_handle()) {
            throw error::cert::InvalidArgumentError("Invalid key");
        }

        EVP_PKEY* this_pkey = X509_get0_pubkey(_handle.get());
        EVP_PKEY* provided_pkey = key.handle();

        int result = EVP_PKEY_eq(this_pkey, provided_pkey);
        // See https://docs.openssl.org/3.1/man3/EVP_PKEY_eq//#return-values
        switch (result) {
            case 1: return true; // Keys are equal
            case 0: return false; // Keys are different
            case -1: throw error::cert::RuntimeError("Failed to compare keys");
            case -2: throw error::cert::RuntimeError("Operation is not supported");
            default: throw error::cert::RuntimeError("Unexpected result from EVP_PKEY_eq");
        }
    }

    bool print_ex(BIO* bio, int name_fmt_flags = XN_FLAG_COMPAT, int cert_print_flags = X509_FLAG_COMPAT) const noexcept {
        return X509_print_ex(bio, _handle.get(), name_fmt_flags, cert_print_flags) == 1;
    }

    bool print(FILE* stream = stdout) const noexcept {
        auto bio_out = BioWrapper(BIO_new_fp(stream, BIO_NOCLOSE));
        const auto ret = print_ex(bio_out.get());
        return ret;
    }

    virtual void load(IoSink& sink) {
        if (!sink.is_open()) {
            throw error::cert::InvalidArgumentError("IoSink is not open");
        }

        auto* cert = PEM_read_bio_X509(sink.handle(), nullptr, nullptr, nullptr);
        if (!cert) {
            throw error::cert::RuntimeError("Failed to load certificate from: " + sink.source());
        }

        _handle.reset(cert);
    }

    virtual void save(const IoSink& sink) const {
        if (!_handle) {
            throw error::cert::LogicError("Certificate handle is null");
        }
        if (!sink.is_open()) {
            throw error::cert::InvalidArgumentError("IoSink is not open");
        }

        if (!X509_print(sink.handle(), _handle.get()) ||
            !PEM_write_bio_X509(sink.handle(), _handle.get()))
        {
            throw error::cert::RuntimeError("Failed to save certificate to: " + sink.source());
        }
    }

    // Equality operators
    friend bool operator==(const Certificate& lhs, const Certificate& rhs) {
        // Handle null cases
        if (!lhs._handle && !rhs._handle) return true;
        if (!lhs._handle || !rhs._handle) return false;

        // TODO(jweyrich): Do we need to REALLY compare anything besides the handle?
        return X509_cmp(lhs._handle.get(), rhs._handle.get()) == 0 &&
               lhs.subject() == rhs.subject() &&
               lhs.issuer() == rhs.issuer();
    }

    friend bool operator!=(const Certificate& lhs, const Certificate& rhs) {
        return !(lhs == rhs);
    }

    // Swap function for copy-and-swap idiom
    friend void swap(Certificate& a, Certificate& b) noexcept {
        using std::swap;
        swap(a._handle, b._handle);
    }

protected:
    /**
     * @brief Sets an external X509 handle for the certificate.
     * This method allows the Certificate object to wrap an existing X509 handle.
     *
     * @param handle The external X509 handle to set.
     * @param ownership The ownership semantics for the handle. If set to `ResourceOwnership::Transfer`, the Certificate will take ownership of the handle and free it when destroyed.
     *
     * @throws `error::cert::InvalidArgumentError` if the provided handle is null.
     * @throws `error::cert::RuntimeError` if the reference count increment fails.
     */
    void set_external_handle(handle_type* handle, const ResourceOwnership ownership) {
        if (!handle) {
            throw error::cert::InvalidArgumentError("Certificate handle cannot be null");
        }

        if (!should_own_resource(ownership)) {
            // If we are not transferring ownership, we need to increment the reference count.
            if (!X509_up_ref(handle)) {
                throw error::key::RuntimeError("Failed to increment reference count of the external certificate");
            }
        }
        _handle.reset(handle);
    }
private:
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

    void add_extension_from_issuer(int nid, const char* value, X509* issuer) {
        if (!value) {
            throw error::cert::InvalidArgumentError("Extension value cannot be null");
        }

        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, issuer, _handle.get(), nullptr, nullptr, 0);

        auto* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, const_cast<char*>(value));
        if (!ext) {
            throw error::cert::RuntimeError("Failed to create extension with NID: " + std::to_string(nid));
        }

        // Use RAII for extension cleanup
        std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)>
            ext_guard(ext, &X509_EXTENSION_free);

        if (X509_add_ext(_handle.get(), ext, -1) == 0) {
            throw error::cert::RuntimeError("Failed to add extension with NID: " + std::to_string(nid));
        }
    }

    handle_ptr _handle{nullptr, Deleter()};
};

} // namespace sslpkix