#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "sslpkix/iosink.h"
#include "sslpkix/x509/cert.h"
#include "sslpkix/x509/cert_name.h"
#include "sslpkix/x509/cert_store.h"
#include "sslpkix/x509/digest.h"
#include "sslpkix/x509/key.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <cstring>
#include <filesystem>
#include <memory> // For std::unique_ptr
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

using namespace sslpkix;

namespace {

// Whether `T::sign` and `T::matches_private_key` accept a `K`. Only a PrivateKey should do.
template <typename T, typename K>
concept signs_with = requires(T& object, const K& key) { object.sign(key); };

template <typename T, typename K>
concept matches_with = requires(const T& object, const K& key) { object.matches_private_key(key); };

} // namespace

namespace {

// DER encoding of a certificate, used to compare a copy with its original.
std::vector<unsigned char> to_der(const Certificate& cert) {
    // i2d_X509 takes a non-const X509* in older OpenSSL releases.
    X509* x509 = const_cast<X509*>(cert.handle());
    int len = i2d_X509(x509, nullptr);
    REQUIRE(len > 0);
    std::vector<unsigned char> der(static_cast<size_t>(len));
    unsigned char* p = der.data();
    REQUIRE(i2d_X509(x509, &p) == len);
    return der;
}

// Give the certificate a random 128-bit serial, as public CAs do.
void set_128bit_serial(Certificate& cert) {
    BIGNUM* bn = BN_new();
    REQUIRE(bn != nullptr);
    REQUIRE(BN_rand(bn, 128, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ANY) == 1);
    REQUIRE(BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(cert.handle())) != nullptr);
    BN_free(bn);
}

} // namespace

// Test fixture for Certificate tests
class CertificateTestFixture {
public:
    CertificateTestFixture() {
        // Create a test RSA key pair
        createTestKeyPair();

        // Create a test certificate name
        createTestCertificateName();
    }

    ~CertificateTestFixture() = default;
    CertificateTestFixture(const CertificateTestFixture&) = delete;
    CertificateTestFixture& operator=(const CertificateTestFixture&) = delete;
    CertificateTestFixture(CertificateTestFixture&&) = delete;
    CertificateTestFixture& operator=(CertificateTestFixture&&) = delete;

protected:
    std::unique_ptr<PrivateKey> test_private_key;
    std::unique_ptr<PublicKey> test_public_key;
    std::unique_ptr<CertificateName> test_subject;
    std::unique_ptr<CertificateName> test_issuer;

private:
    void createTestKeyPair() {
        test_private_key = std::make_unique<PrivateKey>(PrivateKey::generate_rsa(512));
        test_public_key = std::make_unique<PublicKey>(test_private_key->public_key());
    }

    void createTestCertificateName() {
        test_subject = std::make_unique<CertificateName>();
        test_subject->set_country("US");
        test_subject->set_state("California");
        test_subject->set_locality("San Francisco");
        test_subject->set_organization("Test Organization");
        test_subject->set_organizational_unit("Test Unit");
        test_subject->set_common_name("test.example.com");
        test_subject->set_email("test@example.com");

        test_issuer = std::make_unique<CertificateName>();
        test_issuer->set_country("US");
        test_issuer->set_state("California");
        test_issuer->set_locality("San Francisco");
        test_issuer->set_organization("Test CA Organization");
        test_issuer->set_organizational_unit("Test CA Unit");
        test_issuer->set_common_name("ca.example.com");
        test_issuer->set_email("ca@example.com");
    }
};

// Basic Construction Tests
TEST_CASE_METHOD(CertificateTestFixture, "Certificate Construction", "[certificate][construction]") {

    SECTION("Default constructor creates valid certificate") {
        Certificate cert;
        REQUIRE(cert.handle() != nullptr);
        REQUIRE(static_cast<bool>(cert));
    }

    SECTION("wrap shares the X509 and leaves the caller's reference intact") {
        X509* x509 = X509_new();
        REQUIRE(x509 != nullptr);

        {
            Certificate cert = Certificate::wrap(x509);
            REQUIRE(cert.handle() == x509);
            REQUIRE_NOTHROW(cert.set_serial(42));
        }

        // The certificate dropped only its own reference, and the change is visible through ours.
        REQUIRE(ASN1_INTEGER_get(X509_get0_serialNumber(x509)) == 42);
        X509_free(x509);
    }

    SECTION("wrap with a null handle throws") {
        REQUIRE_THROWS_AS(Certificate::wrap(nullptr), std::invalid_argument);
    }
}

// Copy and Move Semantics Tests
TEST_CASE_METHOD(CertificateTestFixture, "Certificate Copy and Move Semantics", "[certificate][semantics]") {

    SECTION("Copy constructor copies a default-constructed certificate") {
        Certificate original;
        Certificate copy(original);
        REQUIRE(copy.handle() != nullptr);
        REQUIRE(copy.handle() != original.handle());
    }

    SECTION("Copy constructor throws for a moved-from certificate") {
        Certificate original;
        Certificate moved(std::move(original));
        REQUIRE_THROWS_AS(Certificate(original), error::cert::InvalidArgumentError);
    }

    SECTION("Copy constructor copies a certificate with a 128-bit serial") {
        Certificate original;
        original.set_version(Certificate::Version::v3);
        set_128bit_serial(original);
        original.set_valid_since(0);
        original.set_valid_until(365);
        original.set_subject(*test_subject);
        original.set_issuer(*test_issuer);
        original.set_pubkey(*test_public_key);
        original.sign(*test_private_key, Digest::TYPE_SHA256);

        Certificate copy(original);
        REQUIRE(copy.handle() != original.handle());
        REQUIRE(ASN1_INTEGER_cmp(X509_get0_serialNumber(copy.handle()),
                                 X509_get0_serialNumber(original.handle())) == 0);
        REQUIRE(to_der(copy) == to_der(original));
    }

    SECTION("Copy constructor copies a certificate without a commonName") {
        CertificateName name;
        name.set_organization("Example Org");

        Certificate original;
        original.set_version(Certificate::Version::v3);
        original.set_serial(12345);
        original.set_valid_since(0);
        original.set_valid_until(365);
        original.set_subject(name);
        original.set_issuer(name);
        original.set_pubkey(*test_public_key);
        original.sign(*test_private_key, Digest::TYPE_SHA256);

        Certificate copy(original);
        REQUIRE(copy.handle() != original.handle());
        REQUIRE(copy.subject() == original.subject());
        REQUIRE(to_der(copy) == to_der(original));
    }

    SECTION("Copy constructor copies an unsigned certificate") {
        Certificate original;
        original.set_version(Certificate::Version::v3);
        original.set_serial(12345);
        original.set_valid_since(0);
        original.set_valid_until(365);
        original.set_subject(*test_subject);
        original.set_issuer(*test_issuer);
        original.set_pubkey(*test_public_key);
        original.add_extension(NID_basic_constraints, "critical,CA:FALSE");
        original.add_extension(NID_key_usage, "critical,digitalSignature");
        REQUIRE_FALSE(original.is_signed());

        Certificate copy(original);
        REQUIRE(copy.handle() != original.handle());
        REQUIRE_FALSE(copy.is_signed());
        REQUIRE(copy.version() == original.version());
        REQUIRE(copy.serial() == original.serial());
        REQUIRE(copy.subject() == original.subject());
        REQUIRE(copy.issuer() == original.issuer());
        REQUIRE(X509_get_ext_count(copy.handle()) == 2);

        // RSA PKCS#1 v1.5 signatures are deterministic, so signing both with the same
        // key gives the same DER only if every TBSCertificate field was copied.
        original.sign(*test_private_key, Digest::TYPE_SHA256);
        copy.sign(*test_private_key, Digest::TYPE_SHA256);
        REQUIRE(to_der(copy) == to_der(original));
    }

    SECTION("Copy of an unsigned certificate is independent of the original") {
        Certificate original;
        original.set_serial(1);
        original.set_subject(*test_subject);

        Certificate copy(original);
        original.set_serial(2);
        original.set_subject(*test_issuer);
        REQUIRE(copy.serial() == 1);
        REQUIRE(copy.subject() == *test_subject);
    }

    SECTION("Copy assignment copies a certificate with a 128-bit serial") {
        Certificate original;
        set_128bit_serial(original);

        Certificate copy;
        copy = original;
        REQUIRE(copy.handle() != original.handle());
        REQUIRE(ASN1_INTEGER_cmp(X509_get0_serialNumber(copy.handle()),
                                 X509_get0_serialNumber(original.handle())) == 0);
    }

    SECTION("has_required_fields accepts a 128-bit serial") {
        Certificate cert;
        cert.set_version(Certificate::Version::v3);
        set_128bit_serial(cert);
        cert.set_valid_since(0);
        cert.set_valid_until(365);
        cert.set_subject(*test_subject);
        cert.set_issuer(*test_issuer);
        cert.set_pubkey(*test_public_key);
        cert.sign(*test_private_key, Digest::TYPE_SHA256);

        REQUIRE(cert.has_required_fields());
    }

    SECTION("has_required_fields rejects a certificate without a serial") {
        Certificate cert;
        REQUIRE_FALSE(cert.has_required_fields());
    }

    SECTION("Copy constructor creates independent copy") {
        Certificate original;
        original.set_version(Certificate::Version::v3);
        original.set_serial(12345);
        original.set_valid_since(0);
        original.set_valid_until(365);
        original.set_subject(*test_subject);
        original.set_issuer(*test_issuer);
        original.set_pubkey(*test_public_key);
        original.sign(*test_private_key, Digest::TYPE_SHA256);

        Certificate copy(original);
        REQUIRE(copy.handle() != original.handle()); // Different handles
        REQUIRE(copy.version() == original.version());
        REQUIRE(copy.serial() == original.serial());
    }

    SECTION("Copy assignment works correctly") {
        Certificate original;
        original.set_version(Certificate::Version::v3);
        original.set_serial(54321);
        original.set_valid_since(0);
        original.set_valid_until(365);
        original.set_subject(*test_subject);
        original.set_issuer(*test_issuer);
        original.set_pubkey(*test_public_key);
        original.sign(*test_private_key, Digest::TYPE_SHA256);

        Certificate copy;
        copy = original;

        REQUIRE(copy.version() == original.version());
        REQUIRE(copy.serial() == original.serial());
    }

    SECTION("Self-assignment is safe") {
        Certificate cert;
        cert.set_version(Certificate::Version::v3);
        cert.set_serial(99999);
        cert.set_valid_since(0);
        cert.set_valid_until(365);
        cert.set_subject(*test_subject);
        cert.set_issuer(*test_issuer);
        cert.set_pubkey(*test_public_key);
        cert.sign(*test_private_key, Digest::TYPE_SHA256);

#ifdef __clang__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wself-assign-overloaded"
#endif

        cert = cert; // Self-assignment

#ifdef __clang__
#pragma clang diagnostic pop
#endif

        REQUIRE(cert.version() == Certificate::Version::v3);
        REQUIRE(cert.serial() == 99999);
    }

    SECTION("Move constructor") {
        Certificate original;
        original.set_version(Certificate::Version::v3);
        X509* original_handle = original.handle();

        Certificate moved(std::move(original));
        REQUIRE(moved.handle() == original_handle);
        REQUIRE(moved.version() == Certificate::Version::v3);
    }

    SECTION("Move assignment") {
        Certificate original;
        original.set_version(Certificate::Version::v3);
        X509* original_handle = original.handle();

        Certificate moved;
        moved = std::move(original);

        REQUIRE(moved.handle() == original_handle);
        REQUIRE(moved.version() == Certificate::Version::v3);
    }
}

// Version Tests
TEST_CASE_METHOD(CertificateTestFixture, "Certificate Version", "[certificate][version]") {

    SECTION("Set and get version v1") {
        Certificate cert;
        cert.set_version(Certificate::Version::v1);
        REQUIRE(cert.version() == Certificate::Version::v1);
    }

    SECTION("Set and get version v2") {
        Certificate cert;
        cert.set_version(Certificate::Version::v2);
        REQUIRE(cert.version() == Certificate::Version::v2);
    }

    SECTION("Set and get version v3") {
        Certificate cert;
        cert.set_version(Certificate::Version::v3);
        REQUIRE(cert.version() == Certificate::Version::v3);
    }

    SECTION("Setting invalid version throws") {
        Certificate cert;
        REQUIRE_THROWS_AS(cert.set_version(Certificate::Version::invalid), std::invalid_argument);
    }
}

// Serial Number Tests
TEST_CASE_METHOD(CertificateTestFixture, "Certificate Serial Number", "[certificate][serial]") {

    SECTION("Set and get serial number") {
        Certificate cert;
        cert.set_serial(123456789L);
        REQUIRE(cert.serial() == 123456789L);
    }

    SECTION("Set serial number to zero") {
        Certificate cert;
        cert.set_serial(0);
        REQUIRE(cert.serial() == 0);
    }

    SECTION("Set large serial number") {
        Certificate cert;
        long large_serial = 0x7FFFFFFFL;
        cert.set_serial(large_serial);
        REQUIRE(cert.serial() == large_serial);
    }

    SECTION("Round-trips serial 0xffffffff") {
        Certificate cert;
        cert.set_serial(0xffffffffLL);
        REQUIRE(cert.serial() == 0xffffffffLL);
        REQUIRE(cert.serial_hex() == "FFFFFFFF");
    }

    SECTION("Round-trips the int64_t limits") {
        Certificate cert;
        cert.set_serial(INT64_MAX);
        REQUIRE(cert.serial() == INT64_MAX);
        REQUIRE(cert.serial_hex() == "7FFFFFFFFFFFFFFF");
        cert.set_serial(INT64_MIN);
        REQUIRE(cert.serial() == INT64_MIN);
        REQUIRE(cert.serial_hex() == "-8000000000000000");
    }

    SECTION("Round-trips serial -1") {
        Certificate cert;
        cert.set_serial(-1);
        REQUIRE(cert.serial() == -1);
    }

    SECTION("serial() throws for a 128-bit serial, which serial_hex() returns") {
        Certificate cert;
        set_128bit_serial(cert);
        REQUIRE_THROWS_AS(cert.serial(), std::overflow_error);

        BIGNUM* bn = ASN1_INTEGER_to_BN(X509_get0_serialNumber(cert.handle()), nullptr);
        REQUIRE(bn != nullptr);
        char* hex = BN_bn2hex(bn);
        REQUIRE(hex != nullptr);
        const std::string expected(hex);
        OPENSSL_free(hex);
        BN_free(bn);
        REQUIRE(expected.size() == 32);
        REQUIRE(cert.serial_hex() == expected);
    }

    SECTION("set_serial_bytes sets a 128-bit serial") {
        Certificate cert;
        const std::vector<uint8_t> bytes = {
            0x9A, 0x3B, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD};
        cert.set_serial_bytes(bytes);
        REQUIRE(cert.serial_hex() == "9A3B00112233445566778899AABBCCDD");
        REQUIRE_THROWS_AS(cert.serial(), std::overflow_error);
        REQUIRE(ASN1_STRING_length(X509_get0_serialNumber(cert.handle())) == 16);
    }

    SECTION("set_serial_bytes reads the bytes as an unsigned big-endian integer") {
        Certificate cert;
        cert.set_serial_bytes({0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF});
        REQUIRE(cert.serial() == 0xffffffffLL);
        REQUIRE(cert.serial_hex() == "FFFFFFFF");
    }

    SECTION("set_serial_bytes rejects an empty serial") {
        Certificate cert;
        REQUIRE_THROWS_AS(cert.set_serial_bytes({}), std::invalid_argument);
    }

    SECTION("Serial accessors throw on a moved-from certificate") {
        Certificate cert;
        Certificate other(std::move(cert));
        REQUIRE_THROWS_AS(cert.serial(), std::logic_error);
        REQUIRE_THROWS_AS(cert.serial_hex(), std::logic_error);
        REQUIRE_THROWS_AS(cert.set_serial(1), std::logic_error);
        REQUIRE_THROWS_AS(cert.set_serial_bytes({0x01}), std::logic_error);
    }
}

// Validity Period Tests
TEST_CASE_METHOD(CertificateTestFixture, "Certificate Validity Period", "[certificate][validity]") {

    SECTION("Set valid since (past)") {
        Certificate cert;
        REQUIRE_NOTHROW(cert.set_valid_since(-1)); // 1 day ago
    }

    SECTION("Set valid since (present)") {
        Certificate cert;
        REQUIRE_NOTHROW(cert.set_valid_since(0)); // Today
    }

    SECTION("Set valid until (future)") {
        Certificate cert;
        REQUIRE_NOTHROW(cert.set_valid_until(365)); // 1 year from now
    }

    SECTION("Set validity period together") {
        Certificate cert;
        REQUIRE_NOTHROW(cert.set_valid_since(0));
        REQUIRE_NOTHROW(cert.set_valid_until(365));
    }
}

TEST_CASE("asn1_time_to_time_t reads the time as UTC", "[certificate][validity]") {
    // ASN1_TIME_set_string picks UTCTime for 13 characters and
    // GeneralizedTime for 15.
    auto convert = [](const char* text) {
        std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> time(ASN1_TIME_new(), ASN1_TIME_free);
        REQUIRE(time != nullptr);
        REQUIRE(ASN1_TIME_set_string(time.get(), text) == 1);
        return detail::asn1_time_to_time_t(time.get());
    };

    SECTION("UTCTime") {
        REQUIRE(convert("700101000000Z") == 0);
        REQUIRE(convert("250101000000Z") == 1735689600);
        REQUIRE(convert("240229123456Z") == 1709210096);
        REQUIRE(convert("500101000000Z") == -631152000);
    }

    SECTION("GeneralizedTime") {
        REQUIRE(convert("19700101000000Z") == 0);
        REQUIRE(convert("19500101000000Z") == -631152000);
    }

    SECTION("Dates past 2038 when time_t is 64-bit") {
        if constexpr (sizeof(time_t) >= 8) {
            REQUIRE(convert("491231235959Z") == 2524607999);
            REQUIRE(convert("20500101000000Z") == 2524608000);
            REQUIRE(convert("99991231235959Z") == 253402300799);
        } else {
            REQUIRE(convert("20500101000000Z") == -1);
        }
    }

    SECTION("An invalid time gives -1") {
        std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> time(ASN1_TIME_new(), ASN1_TIME_free);
        REQUIRE(time != nullptr);
        REQUIRE(ASN1_STRING_set(time.get(), "not a time", -1) == 1);
        REQUIRE(detail::asn1_time_to_time_t(time.get()) == -1);
        ERR_clear_error();
    }
}

// Public Key Tests
TEST_CASE_METHOD(CertificateTestFixture, "Certificate Public Key", "[certificate][pubkey]") {

    SECTION("Set and get public key") {
        Certificate cert;
        REQUIRE_NOTHROW(cert.set_pubkey(*test_public_key));

        auto retrieved_key = cert.pubkey();
        REQUIRE(retrieved_key.algorithm() == test_public_key->algorithm());
    }

    SECTION("Set public key with a moved-from key throws") {
        Certificate cert;
        PublicKey key = *test_public_key;
        PublicKey other(std::move(key));
        REQUIRE_THROWS_AS(cert.set_pubkey(key), std::invalid_argument);
    }

    SECTION("The returned key has no private part, even when a PrivateKey was set") {
        Certificate cert;
        cert.set_pubkey(*test_private_key);

        // X509_set_pubkey keeps a reference to the key pair it was given, so X509_get0_pubkey
        // returns the private part too. pubkey() must not.
        REQUIRE(detail::has_private_key(X509_get0_pubkey(cert.handle())));

        PublicKey retrieved_key = cert.pubkey();
        REQUIRE(retrieved_key == *test_private_key);
        REQUIRE_FALSE(detail::has_private_key(retrieved_key.handle()));
    }

    SECTION("Getting the public key of a certificate without one leaves no OpenSSL error queued") {
        Certificate cert;
        ERR_clear_error();
        REQUIRE_THROWS_AS(cert.pubkey(), std::runtime_error);
        REQUIRE(ERR_peek_error() == 0);
    }

    SECTION("An undecodable public key keeps the decoder's errors as the reason") {
        // A SubjectPublicKeyInfo whose algorithm no decoder supports: it encodes, but does not decode.
        Certificate cert;
        auto* bits = static_cast<unsigned char*>(OPENSSL_malloc(4));
        REQUIRE(bits != nullptr);
        std::memset(bits, 1, 4);
        REQUIRE(X509_PUBKEY_set0_param(X509_get_X509_PUBKEY(cert.handle()), OBJ_nid2obj(NID_commonName),
                                       V_ASN1_UNDEF, nullptr, bits, 4) == 1);

        std::string reason;
        std::size_t error_count = 0;
        try {
            cert.pubkey();
        } catch (const error::cert::RuntimeError& e) {
            reason = e.reason();
            error_count = e.errors().size();
        }
        REQUIRE_FALSE(reason.empty());
        REQUIRE(error_count > 0);
        REQUIRE(ERR_peek_error() == 0);
    }

    SECTION("Get public key from certificate without key") {
        Certificate cert;
        // A new certificate doesn't have a public key set
        REQUIRE_THROWS_AS(cert.pubkey(), std::runtime_error);
    }
}

// Subject and Issuer Tests
TEST_CASE_METHOD(CertificateTestFixture, "Certificate Subject and Issuer", "[certificate][names]") {

    SECTION("Set and get subject") {
        Certificate cert;
        cert.set_subject(*test_subject);

        auto retrieved_subject = cert.subject();
        REQUIRE(retrieved_subject == *test_subject);
        REQUIRE(retrieved_subject.common_name() == "test.example.com");
    }

    SECTION("Set and get issuer") {
        Certificate cert;
        cert.set_issuer(*test_issuer);

        auto retrieved_issuer = cert.issuer();
        REQUIRE(retrieved_issuer == *test_issuer);
        REQUIRE(retrieved_issuer.common_name() == "ca.example.com");
    }

    SECTION("Set an empty subject") {
        Certificate cert;
        CertificateName empty_name; // Empty name
        REQUIRE_NOTHROW(cert.set_subject(empty_name));
    }

    SECTION("Set an empty issuer") {
        Certificate cert;
        CertificateName empty_name; // Empty name
        REQUIRE_NOTHROW(cert.set_issuer(empty_name));
    }
}

// Extension Tests
TEST_CASE_METHOD(CertificateTestFixture, "Certificate Extensions", "[certificate][extensions]") {

    SECTION("Add basic constraint extension") {
        Certificate cert;
        REQUIRE_NOTHROW(cert.add_extension(NID_basic_constraints, "critical,CA:FALSE"));
    }

    SECTION("Add key usage extension") {
        Certificate cert;
        REQUIRE_NOTHROW(cert.add_extension(NID_key_usage, "critical,digitalSignature,keyEncipherment"));
    }

    SECTION("Add subject alternative name extension") {
        Certificate cert;
        REQUIRE_NOTHROW(cert.add_extension(NID_subject_alt_name, "DNS:test.example.com,DNS:www.test.example.com"));
    }

    SECTION("Add extension with null value throws") {
        Certificate cert;
        REQUIRE_THROWS_AS(cert.add_extension(NID_basic_constraints, nullptr), std::invalid_argument);
    }

    SECTION("Add extension with invalid NID") {
        Certificate cert;
        // Using an invalid NID should cause an error
        REQUIRE_THROWS_AS(cert.add_extension(-1, "somevalue"), std::runtime_error);
    }

    SECTION("Add extension with an issuer that has a null handle throws") {
        Certificate cert;
        Certificate issuer;
        Certificate other(std::move(issuer)); // leaves `issuer` with a null handle
        REQUIRE_THROWS_AS(cert.add_extension(NID_authority_key_identifier, "keyid:always", issuer),
                          std::invalid_argument);
    }
}

TEST_CASE_METHOD(CertificateTestFixture, "Certificate Extensions From Issuer", "[certificate][extensions][issuer]") {
    // CA: self-signed, with its own subjectKeyIdentifier.
    Certificate ca;
    ca.set_version(Certificate::Version::v3);
    ca.set_serial(1);
    ca.set_valid_since(0);
    ca.set_valid_until(365);
    ca.set_pubkey(*test_public_key);
    ca.set_subject(*test_issuer);
    ca.set_issuer(*test_issuer);
    ca.add_extension(NID_basic_constraints, "critical,CA:TRUE");
    ca.add_extension(NID_key_usage, "critical,keyCertSign,cRLSign");
    ca.add_extension(NID_subject_key_identifier, "hash");
    ca.add_extension(NID_authority_key_identifier, "keyid:always");
    ca.sign(*test_private_key);

    // Leaf: its own key, issued by the CA.
    auto leaf_key = PrivateKey::generate_rsa(512);
    auto leaf_pubkey = leaf_key.public_key();

    Certificate leaf;
    leaf.set_version(Certificate::Version::v3);
    leaf.set_serial(2);
    leaf.set_valid_since(0);
    leaf.set_valid_until(365);
    leaf.set_pubkey(leaf_pubkey);
    leaf.set_subject(*test_subject);
    leaf.set_issuer(*test_issuer);
    leaf.add_extension(NID_basic_constraints, "critical,CA:FALSE");
    leaf.add_extension(NID_subject_key_identifier, "hash");
    leaf.add_extension(NID_authority_key_identifier, "keyid:always", ca);
    leaf.sign(*test_private_key);

    const ASN1_OCTET_STRING* ca_skid = X509_get0_subject_key_id(ca.handle());
    const ASN1_OCTET_STRING* leaf_skid = X509_get0_subject_key_id(leaf.handle());
    const ASN1_OCTET_STRING* leaf_akid = X509_get0_authority_key_id(leaf.handle());
    REQUIRE(ca_skid != nullptr);
    REQUIRE(leaf_skid != nullptr);
    REQUIRE(leaf_akid != nullptr);

    SECTION("Self-signed CA AKID equals its own SKID") {
        const ASN1_OCTET_STRING* ca_akid = X509_get0_authority_key_id(ca.handle());
        REQUIRE(ca_akid != nullptr);
        REQUIRE(ASN1_OCTET_STRING_cmp(ca_akid, ca_skid) == 0);
    }

    SECTION("Leaf AKID equals the CA SKID, not the leaf SKID") {
        REQUIRE(ASN1_OCTET_STRING_cmp(leaf_akid, ca_skid) == 0);
        REQUIRE(ASN1_OCTET_STRING_cmp(leaf_akid, leaf_skid) != 0);
    }

    SECTION("Leaf verifies against the trusted CA") {
        CertificateVerifier verifier;
        REQUIRE(verifier.store().add_trusted_cert(ca));
        REQUIRE(verifier.verify(leaf));
    }
}

TEST_CASE_METHOD(CertificateTestFixture, "CertificateVerifier", "[certificate][verifier]") {
    // Build a certificate for `key`, signed by `signer_key` and issued by `issuer` (or self-issued).
    auto make_cert = [&](long serial, const PrivateKey& key, const CertificateName& subject,
                         const CertificateName& issuer_name, const PrivateKey& signer_key,
                         const char* basic_constraints) {
        auto pubkey = key.public_key();
        Certificate cert;
        cert.set_version(Certificate::Version::v3);
        cert.set_serial(serial);
        cert.set_valid_since(0);
        cert.set_valid_until(365);
        cert.set_pubkey(pubkey);
        cert.set_subject(subject);
        cert.set_issuer(issuer_name);
        cert.add_extension(NID_basic_constraints, basic_constraints);
        cert.sign(signer_key);
        return cert;
    };

    CertificateName intermediate_name;
    intermediate_name.add_entry("CN", "Test Intermediate CA");

    auto intermediate_key = PrivateKey::generate_rsa(512);
    auto leaf_key = PrivateKey::generate_rsa(512);

    Certificate root = make_cert(1, *test_private_key, *test_issuer, *test_issuer,
                                 *test_private_key, "critical,CA:TRUE");
    Certificate intermediate = make_cert(2, intermediate_key, intermediate_name, *test_issuer,
                                         *test_private_key, "critical,CA:TRUE");
    Certificate leaf = make_cert(3, leaf_key, *test_subject, intermediate_name,
                                 intermediate_key, "critical,CA:FALSE");

    SECTION("Returns false for an untrusted certificate") {
        CertificateVerifier verifier;
        REQUIRE_FALSE(verifier.verify(root));
        REQUIRE(verifier.last_error() == X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT);
    }

    SECTION("Returns true and clears the error for a trusted certificate") {
        CertificateVerifier verifier;
        REQUIRE(verifier.store().add_trusted_cert(root));
        REQUIRE(verifier.verify(root));
        REQUIRE(verifier.last_error() == X509_V_OK);
    }

    SECTION("Verifies a leaf through an untrusted intermediate") {
        CertificateVerifier verifier;
        REQUIRE(verifier.store().add_trusted_cert(root));

        // Without the intermediate, the chain cannot be built.
        REQUIRE_FALSE(verifier.verify(leaf));
        REQUIRE(verifier.last_error() == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);

        STACK_OF(X509)* untrusted = sk_X509_new_null();
        REQUIRE(untrusted != nullptr);
        REQUIRE(sk_X509_push(untrusted, intermediate.handle()) > 0);
        const bool verified = verifier.verify(leaf, 0, -1, untrusted);
        const int error = verifier.last_error();
        sk_X509_free(untrusted); // The stack does not own the certificate.

        REQUIRE(verified);
        REQUIRE(error == X509_V_OK);
    }

    SECTION("Applies the verification flags") {
        // Check a leaf, not the root: OpenSSL 3.5 and later skip the revocation
        // check for a self-signed trust anchor.
        Certificate root_issued = make_cert(5, leaf_key, *test_subject, *test_issuer,
                                            *test_private_key, "critical,CA:FALSE");

        CertificateVerifier verifier;
        REQUIRE(verifier.store().add_trusted_cert(root));
        REQUIRE(verifier.verify(root_issued));

        // No CRL is available, so CRL checking must fail.
        REQUIRE_FALSE(verifier.verify(root_issued, X509_V_FLAG_CRL_CHECK));
        REQUIRE(verifier.last_error() == X509_V_ERR_UNABLE_TO_GET_CRL);
    }

    SECTION("Applies the purpose") {
        Certificate client_only = make_cert(4, leaf_key, *test_subject, *test_issuer,
                                            *test_private_key, "critical,CA:FALSE");
        client_only.add_extension(NID_ext_key_usage, "clientAuth");
        client_only.sign(*test_private_key);

        CertificateVerifier verifier;
        REQUIRE(verifier.store().add_trusted_cert(root));
        REQUIRE(verifier.verify(client_only, 0, X509_PURPOSE_SSL_CLIENT));
        REQUIRE_FALSE(verifier.verify(client_only, 0, X509_PURPOSE_SSL_SERVER));
        REQUIRE(verifier.last_error() == X509_V_ERR_INVALID_PURPOSE);
    }

    SECTION("Throws for an unknown purpose") {
        CertificateVerifier verifier;
        REQUIRE(verifier.store().add_trusted_cert(root));
        REQUIRE_THROWS_AS(verifier.verify(root, 0, 9999), std::invalid_argument);
    }

    SECTION("An unknown purpose keeps OpenSSL's error as the reason") {
        CertificateVerifier verifier;
        REQUIRE(verifier.store().add_trusted_cert(root));
        std::string reason;
        std::size_t error_count = 0;
        try {
            verifier.verify(root, 0, 9999);
        } catch (const error::cert_verifier::InvalidArgumentError& e) {
            reason = e.reason();
            error_count = e.errors().size();
        }
        REQUIRE_FALSE(reason.empty());
        REQUIRE(error_count > 0);
        REQUIRE(ERR_peek_error() == 0);
    }

    SECTION("Throws for a certificate with a null handle") {
        Certificate moved_from;
        Certificate other(std::move(moved_from)); // leaves `moved_from` with a null handle
        CertificateVerifier verifier;
        REQUIRE_THROWS_AS(verifier.verify(moved_from), std::invalid_argument);
    }
}

TEST_CASE_METHOD(CertificateTestFixture, "CertificateStore keeps OpenSSL's verification rules", "[certificate][store]") {
    // Issue a certificate for `subject`, signed by `issuer_key`.
    auto issue = [](const PublicKey& pubkey, const CertificateName& subject, const CertificateName& issuer,
                    PrivateKey& issuer_key, int64_t serial, const char* basic_constraints,
                    int valid_since, int valid_until) {
        Certificate cert;
        cert.set_version(Certificate::Version::v3);
        cert.set_serial(serial);
        cert.set_valid_since(valid_since);
        cert.set_valid_until(valid_until);
        cert.set_pubkey(pubkey);
        cert.set_subject(subject);
        cert.set_issuer(issuer);
        cert.add_extension(NID_basic_constraints, basic_constraints);
        cert.sign(issuer_key);
        return cert;
    };

    // Run X509_verify_cert against the store and return the error it reports.
    auto verify_error = [](CertificateStore& store, Certificate& leaf, STACK_OF(X509)* untrusted) {
        std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)> ctx(X509_STORE_CTX_new(), X509_STORE_CTX_free);
        REQUIRE(ctx != nullptr);
        REQUIRE(X509_STORE_CTX_init(ctx.get(), store.handle(), leaf.handle(), untrusted) == 1);
        const int ret = X509_verify_cert(ctx.get());
        const int err = X509_STORE_CTX_get_error(ctx.get());
        REQUIRE((ret == 1) == (err == X509_V_OK));
        return err;
    };

    Certificate root = issue(*test_public_key, *test_issuer, *test_issuer, *test_private_key,
                             1, "critical,CA:TRUE", -30, 365);

    auto leaf_key = PrivateKey::generate_rsa(512);
    auto leaf_pubkey = leaf_key.public_key();

    CertificateStore store;
    REQUIRE(store.add_trusted_cert(root));

    SECTION("No verify callback is installed") {
        REQUIRE(X509_STORE_get_verify_cb(store.handle()) == nullptr);
    }

    SECTION("A valid leaf verifies") {
        Certificate leaf = issue(leaf_pubkey, *test_subject, *test_issuer, *test_private_key,
                                 2, "critical,CA:FALSE", 0, 365);
        REQUIRE(verify_error(store, leaf, nullptr) == X509_V_OK);
    }

    SECTION("An expired leaf fails") {
        Certificate leaf = issue(leaf_pubkey, *test_subject, *test_issuer, *test_private_key,
                                 2, "critical,CA:FALSE", -30, -1);
        REQUIRE(verify_error(store, leaf, nullptr) == X509_V_ERR_CERT_HAS_EXPIRED);
    }

    SECTION("A leaf issued by a non-CA certificate fails") {
        auto mid_key = PrivateKey::generate_rsa(512);
        auto mid_pubkey = mid_key.public_key();
        CertificateName mid_name;
        mid_name.set_common_name("not-a-ca.example.com");

        Certificate mid = issue(mid_pubkey, mid_name, *test_issuer, *test_private_key,
                                3, "critical,CA:FALSE", 0, 365);
        Certificate leaf = issue(leaf_pubkey, *test_subject, mid_name, mid_key,
                                 4, "critical,CA:FALSE", 0, 365);

        auto free_stack = [](STACK_OF(X509)* sk) { sk_X509_free(sk); };
        std::unique_ptr<STACK_OF(X509), decltype(free_stack)> untrusted(sk_X509_new_null(), free_stack);
        REQUIRE(untrusted != nullptr);
        REQUIRE(sk_X509_push(untrusted.get(), mid.handle()) == 1);
        REQUIRE(verify_error(store, leaf, untrusted.get()) == X509_V_ERR_INVALID_CA);
    }
}

TEST_CASE_METHOD(CertificateTestFixture, "CertificateStoreContext holds its own reference to the store", "[certificate][store]") {
    Certificate root;
    root.set_version(Certificate::Version::v3);
    root.set_serial(1);
    root.set_valid_since(0);
    root.set_valid_until(365);
    root.set_pubkey(*test_public_key);
    root.set_subject(*test_issuer);
    root.set_issuer(*test_issuer);
    root.add_extension(NID_basic_constraints, "critical,CA:TRUE");
    root.sign(*test_private_key);

    // Run X509_verify_cert on the context and return the error it reports.
    auto verify_error = [](CertificateStoreContext& ctx, Certificate& cert) {
        X509_STORE_CTX_set_cert(ctx.handle(), cert.handle());
        const int ret = X509_verify_cert(ctx.handle());
        const int err = X509_STORE_CTX_get_error(ctx.handle());
        REQUIRE((ret == 1) == (err == X509_V_OK));
        return err;
    };

    SECTION("The context outlives the store it was built from") {
        std::optional<CertificateStoreContext> ctx;
        {
            CertificateStore store;
            REQUIRE(store.add_trusted_cert(root));
            ctx.emplace(store);
        }
        REQUIRE(X509_STORE_CTX_get0_store(ctx->handle()) != nullptr);
        REQUIRE(verify_error(*ctx, root) == X509_V_OK);
    }

    SECTION("Moving the store leaves the context on the same X509_STORE") {
        CertificateStore store;
        CertificateStoreContext ctx(store);
        X509_STORE* const handle = store.handle();

        CertificateStore moved(std::move(store));
        REQUIRE(moved.handle() == handle);
        REQUIRE(X509_STORE_CTX_get0_store(ctx.handle()) == handle);

        // A certificate trusted through the moved-to store is seen by the context.
        REQUIRE(moved.add_trusted_cert(root));
        REQUIRE(verify_error(ctx, root) == X509_V_OK);
    }

    SECTION("Throws for a store with a null handle") {
        CertificateStore store;
        CertificateStore other(std::move(store)); // leaves `store` with a null handle
        REQUIRE_THROWS_AS(CertificateStoreContext{store}, std::invalid_argument);
    }
}

TEST_CASE("CertificateStore::set_flags", "[certificate][store]") {
    SECTION("Sets the flags on the store") {
        CertificateStore store;
        store.set_flags(X509_V_FLAG_PARTIAL_CHAIN);
        const X509_VERIFY_PARAM* param = X509_STORE_get0_param(store.handle());
        REQUIRE(param != nullptr);
        REQUIRE((X509_VERIFY_PARAM_get_flags(param) & X509_V_FLAG_PARTIAL_CHAIN) != 0);
    }

    SECTION("Throws when the store has no handle") {
        CertificateStore moved_from;
        CertificateStore other(std::move(moved_from)); // leaves `moved_from` with a null handle
        REQUIRE_THROWS_AS(moved_from.set_flags(X509_V_FLAG_PARTIAL_CHAIN), std::logic_error);
    }
}

// Signing Tests
TEST_CASE_METHOD(CertificateTestFixture, "Certificate Signing", "[certificate][signing]") {

    SECTION("Sign certificate with private key") {
        Certificate cert;
        cert.set_version(Certificate::Version::v3);
        cert.set_serial(12345);
        cert.set_valid_since(0);
        cert.set_valid_until(365);
        cert.set_pubkey(*test_public_key);
        cert.set_subject(*test_subject);
        cert.set_issuer(*test_issuer);

        REQUIRE(test_private_key->can_sign());
        REQUIRE_NOTHROW(cert.sign(*test_private_key, Digest::TYPE_SHA256));
    }

    SECTION("Sign with invalid key throws") {
        Certificate cert;
        cert.set_version(Certificate::Version::v3);
        cert.set_serial(12345);
        cert.set_valid_since(0);
        cert.set_valid_until(365);
        cert.set_subject(*test_subject);
        cert.set_issuer(*test_issuer);
        cert.set_pubkey(*test_public_key);

        PrivateKey moved_from = *test_private_key;
        PrivateKey other(std::move(moved_from));
        REQUIRE_THROWS_AS(cert.sign(moved_from), std::invalid_argument);
    }

    SECTION("Sign with the default digest uses SHA-256") {
        Certificate cert;
        cert.set_version(Certificate::Version::v3);
        cert.set_serial(12345);
        cert.set_valid_since(0);
        cert.set_valid_until(365);
        cert.set_pubkey(*test_public_key);
        cert.set_subject(*test_subject);
        cert.set_issuer(*test_issuer);

        REQUIRE_NOTHROW(cert.sign(*test_private_key));
        REQUIRE(X509_get_signature_nid(cert.handle()) == NID_sha256WithRSAEncryption);
    }

    SECTION("Sign certificate with different digest algorithms") {
        Certificate cert;
        cert.set_version(Certificate::Version::v3);
        cert.set_serial(12345);
        cert.set_valid_since(0);
        cert.set_valid_until(365);
        cert.set_pubkey(*test_public_key);
        cert.set_subject(*test_subject);
        cert.set_issuer(*test_issuer);

        REQUIRE(test_private_key->can_sign());
        REQUIRE_NOTHROW(cert.sign(*test_private_key, Digest::TYPE_SHA1));
        REQUIRE_NOTHROW(cert.sign(*test_private_key, Digest::TYPE_SHA256));
    }
}

TEST_CASE_METHOD(CertificateTestFixture, "Certificate signs with non-RSA keys", "[certificate][signing]") {
    std::optional<PrivateKey> generated;
    // Ed25519 and Ed448 hash internally, so the requested digest must be ignored for them.
    Digest::type_e digest = Digest::TYPE_SHA1;
    int expected_sig_nid = NID_undef;

    SECTION("ED25519") {
        generated = PrivateKey::generate_ed(traits::ED::KeyGroup::ED25519);
        expected_sig_nid = NID_ED25519;
    }
    SECTION("ED448") {
        generated = PrivateKey::generate_ed(traits::ED::KeyGroup::ED448);
        expected_sig_nid = NID_ED448;
    }
    SECTION("ED25519 ignores an explicit digest") {
        generated = PrivateKey::generate_ed(traits::ED::KeyGroup::ED25519);
        digest = Digest::TYPE_SHA512;
        expected_sig_nid = NID_ED25519;
    }
#ifndef OPENSSL_NO_EC
    SECTION("EC still uses the requested digest") {
        generated = PrivateKey::generate_ec(traits::EC::KeyGroup::P256);
        digest = Digest::TYPE_SHA256;
        expected_sig_nid = NID_ecdsa_with_SHA256;
    }
#endif

    REQUIRE(generated.has_value());
    const PrivateKey& private_key = *generated;
    PublicKey public_key = private_key.public_key();

    Certificate cert;
    cert.set_version(Certificate::Version::v3);
    cert.set_serial(12345);
    cert.set_valid_since(0);
    cert.set_valid_until(365);
    cert.set_pubkey(public_key);
    cert.set_subject(*test_subject);
    cert.set_issuer(*test_subject);

    REQUIRE_NOTHROW(cert.sign(private_key, digest));
    REQUIRE(cert.verify_signature(public_key));
    REQUIRE(X509_get_signature_nid(cert.handle()) == expected_sig_nid);
}

// Verification Tests
TEST_CASE_METHOD(CertificateTestFixture, "Certificate Verification", "[certificate][verification]") {

    SECTION("Verify signature with correct key") {
        Certificate cert;
        cert.set_version(Certificate::Version::v3);
        cert.set_serial(12345);
        cert.set_valid_since(0);
        cert.set_valid_until(365);
        cert.set_pubkey(*test_public_key);
        cert.set_subject(*test_subject);
        cert.set_issuer(*test_issuer);
        cert.sign(*test_private_key);

        REQUIRE(cert.verify_signature(*test_public_key));
    }

    SECTION("Check private key matches certificate") {
        Certificate cert;
        cert.set_pubkey(*test_public_key);

        REQUIRE(cert.matches_private_key(*test_private_key));
    }

    SECTION("Signing and matching require a PrivateKey") {
        static_assert(signs_with<Certificate, PrivateKey>);
        static_assert(!signs_with<Certificate, PublicKey>);
        static_assert(matches_with<Certificate, PrivateKey>);
        static_assert(!matches_with<Certificate, PublicKey>);
    }

#ifndef OPENSSL_NO_EC
    SECTION("Key of a different type does not match certificate") {
        Certificate cert;
        cert.set_pubkey(*test_public_key);

        auto ec_key = PrivateKey::generate_ec(traits::EC::KeyGroup::P256);
        REQUIRE_NOTHROW(cert.matches_private_key(ec_key));
        REQUIRE_FALSE(cert.matches_private_key(ec_key));
    }
#endif

    SECTION("Verify with wrong key returns false") {
        Certificate cert;
        cert.set_version(Certificate::Version::v3);
        cert.set_serial(12345);
        cert.set_valid_since(0);
        cert.set_valid_until(365);
        cert.set_pubkey(*test_public_key);
        cert.set_subject(*test_subject);
        cert.set_issuer(*test_issuer);
        cert.sign(*test_private_key);

        // Create a different key for verification
        auto different_key = PrivateKey::generate_rsa(512).public_key();
        REQUIRE_FALSE(cert.verify_signature(different_key));
    }
}

// Equality and Comparison Tests
TEST_CASE_METHOD(CertificateTestFixture, "Certificate Equality and Comparison", "[certificate][equality]") {

    SECTION("Equal certificates compare equal") {
        Certificate cert1;
        cert1.set_version(Certificate::Version::v3);
        cert1.set_serial(12345);
        cert1.set_valid_since(0);
        cert1.set_valid_until(365);
        cert1.set_subject(*test_subject);
        cert1.set_issuer(*test_issuer);
        cert1.set_pubkey(*test_public_key);
        cert1.sign(*test_private_key, Digest::TYPE_SHA256);

        Certificate cert2(cert1); // Copy constructor

        REQUIRE(cert1 == cert2);
        REQUIRE_FALSE(cert1 != cert2);
    }

    SECTION("Different certificates compare unequal") {
        Certificate cert1;
        cert1.set_version(Certificate::Version::v3);
        cert1.set_serial(12345);
        cert1.set_valid_since(0);
        cert1.set_valid_until(365);
        cert1.set_subject(*test_subject);
        cert1.set_issuer(*test_issuer);
        cert1.set_pubkey(*test_public_key);
        cert1.sign(*test_private_key, Digest::TYPE_SHA256);

        Certificate cert2;
        cert2.set_version(Certificate::Version::v3);
        cert2.set_serial(54321); // Different serial
        cert2.set_valid_since(0);
        cert2.set_valid_until(365);
        cert2.set_subject(*test_subject);
        cert2.set_issuer(*test_issuer);
        cert2.set_pubkey(*test_public_key);
        cert2.sign(*test_private_key, Digest::TYPE_SHA256);

        REQUIRE_FALSE(cert1 == cert2);
        REQUIRE(cert1 != cert2);
    }

    SECTION("Empty certificates compare equal") {
        Certificate cert1;
        Certificate cert2;
        REQUIRE(cert1 == cert2);
        REQUIRE_FALSE(cert1 != cert2);
    }

    // Build an unsigned certificate. Only the serial differs between calls.
    auto make_unsigned = [&](int64_t serial) {
        Certificate cert;
        cert.set_version(Certificate::Version::v3);
        cert.set_serial(serial);
        cert.set_valid_since(0);
        cert.set_valid_until(365);
        cert.set_subject(*test_subject);
        cert.set_issuer(*test_issuer);
        cert.set_pubkey(*test_public_key);
        return cert;
    };

    SECTION("An unsigned certificate equals its copy") {
        Certificate cert1 = make_unsigned(12345);
        Certificate cert2(cert1);
        REQUIRE(cert1 == cert2);
    }

    // X509_cmp returns 0 for any two unsigned certificates, because it cannot hash them.
    SECTION("Unsigned certificates with different serials compare unequal") {
        Certificate cert1 = make_unsigned(12345);
        Certificate cert2 = make_unsigned(54321);
        REQUIRE(cert1 != cert2);
    }

    // X509_cmp caches a hash of each certificate the first time it sees it, and never refreshes it.
    SECTION("Certificates compared before signing compare unequal after signing") {
        Certificate cert1 = make_unsigned(12345);
        Certificate cert2 = make_unsigned(54321);
        REQUIRE(cert1 != cert2);
        cert1.sign(*test_private_key, Digest::TYPE_SHA256);
        cert2.sign(*test_private_key, Digest::TYPE_SHA256);
        REQUIRE(cert1 != cert2);
    }

    SECTION("A signed certificate changed after a comparison compares unequal") {
        Certificate cert1 = make_unsigned(12345);
        cert1.sign(*test_private_key, Digest::TYPE_SHA256);
        Certificate cert2(cert1);
        REQUIRE(cert1 == cert2);
        cert2.set_serial(54321);
        REQUIRE(cert1 != cert2);
    }

    SECTION("A signed certificate and its unsigned original compare unequal") {
        Certificate unsigned_cert = make_unsigned(12345);
        Certificate signed_cert(unsigned_cert);
        signed_cert.sign(*test_private_key, Digest::TYPE_SHA256);
        REQUIRE(unsigned_cert != signed_cert);
    }

    SECTION("Certificates that differ only in an extension compare unequal") {
        Certificate cert1 = make_unsigned(12345);
        Certificate cert2(cert1);
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, nullptr, NID_basic_constraints, "critical,CA:TRUE");
        REQUIRE(ext != nullptr);
        REQUIRE(X509_add_ext(cert2.handle(), ext, -1) == 1);
        X509_EXTENSION_free(ext);
        REQUIRE(cert1 != cert2);
    }

    SECTION("A certificate equals a wrapper of its own handle") {
        Certificate cert = make_unsigned(12345);
        Certificate wrapper = Certificate::wrap(cert.handle());
        REQUIRE(cert == wrapper);
    }
}

// Complete Certificate Creation Test
TEST_CASE_METHOD(CertificateTestFixture, "Complete Certificate Creation", "[certificate][integration]") {

    SECTION("Create a complete self-signed certificate") {
        Certificate cert;

        // Set basic certificate information
        cert.set_version(Certificate::Version::v3);
        cert.set_serial(1);
        cert.set_valid_since(0);
        cert.set_valid_until(365);

        // Set subject and issuer (self-signed)
        cert.set_subject(*test_subject);
        cert.set_issuer(*test_subject); // Self-signed

        // Set public key
        cert.set_pubkey(*test_public_key);

        // Add extensions
        cert.add_extension(NID_basic_constraints, "critical,CA:TRUE");
        cert.add_extension(NID_key_usage, "critical,keyCertSign,cRLSign");
        cert.add_extension(NID_subject_key_identifier, "hash");

        // Sign the certificate
        cert.sign(*test_private_key, Digest::TYPE_SHA256);

        // Verify the certificate
        REQUIRE(cert.version() == Certificate::Version::v3);
        REQUIRE(cert.serial() == 1);
        REQUIRE(cert.verify_signature(*test_public_key));
        REQUIRE(cert.matches_private_key(*test_private_key));

        auto subject = cert.subject();
        REQUIRE(subject.common_name() == "test.example.com");

        auto issuer = cert.issuer();
        REQUIRE(issuer.common_name() == "test.example.com"); // Self-signed
    }
}

TEST_CASE_METHOD(CertificateTestFixture, "Certificate Save", "[certificate][save]") {
    Certificate cert;
    cert.set_version(Certificate::Version::v3);
    cert.set_serial(1);
    cert.set_valid_since(0);
    cert.set_valid_until(365);
    cert.set_subject(*test_subject);
    cert.set_issuer(*test_subject);
    cert.set_pubkey(*test_public_key);
    cert.sign(*test_private_key, Digest::TYPE_SHA256);

    MemorySink sink;
    sink.open_rw();
    REQUIRE_NOTHROW(cert.save(sink));
    const std::string saved = sink.read_all();

    SECTION("Output is PEM from the first byte") {
        REQUIRE(saved.rfind("-----BEGIN CERTIFICATE-----\n", 0) == 0);
    }

    SECTION("Output is exactly the PEM encoding, with no text dump") {
        MemorySink expected;
        expected.open_rw();
        REQUIRE(PEM_write_bio_X509(expected.handle(), cert.handle()) == 1);
        REQUIRE(saved == expected.read_all());
    }
}

TEST_CASE_METHOD(CertificateTestFixture, "Certificate Load", "[certificate][load]") {
    Certificate cert;
    cert.set_version(Certificate::Version::v3);
    set_128bit_serial(cert);
    cert.set_valid_since(0);
    cert.set_valid_until(365);
    cert.set_subject(*test_subject);
    cert.set_issuer(*test_issuer);
    cert.set_pubkey(*test_public_key);
    cert.sign(*test_private_key);

    SECTION("A saved certificate loads back unchanged") {
        MemorySink sink;
        sink.open_rw();
        cert.save(sink);

        Certificate loaded;
        REQUIRE_NOTHROW(loaded.load(sink));
        REQUIRE(to_der(loaded) == to_der(cert));
        REQUIRE(loaded.serial_hex() == cert.serial_hex());
        REQUIRE(loaded.subject() == *test_subject);
        REQUIRE(loaded.issuer() == *test_issuer);
        REQUIRE(loaded.verify_signature(*test_public_key));
    }

    SECTION("load replaces the certificate it is called on") {
        MemorySink sink;
        sink.open_rw();
        cert.save(sink);

        Certificate loaded;
        loaded.set_serial(42);
        loaded.load(sink);
        REQUIRE(loaded.serial_hex() == cert.serial_hex());
    }

    SECTION("A saved certificate loads back from a file") {
        const std::string path =
            (std::filesystem::temp_directory_path() / "sslpkix_test_cert_load.pem").string();
        {
            FileSink out;
            out.open(path, "w");
            cert.save(out);
        }

        FileSink in;
        in.open(path, "r");
        Certificate loaded;
        REQUIRE_NOTHROW(loaded.load(in));
        in.close();
        std::filesystem::remove(path);

        REQUIRE(to_der(loaded) == to_der(cert));
    }

    SECTION("Loading from a closed sink throws") {
        MemorySink sink;
        Certificate loaded;
        REQUIRE_THROWS_AS(loaded.load(sink), error::cert::InvalidArgumentError);
    }

    SECTION("Loading data that is not a PEM certificate throws") {
        const std::string garbage = "-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n";
        MemorySink sink;
        sink.open_ro(garbage.c_str());
        Certificate loaded;
        REQUIRE_THROWS_AS(loaded.load(sink), error::cert::RuntimeError);
    }

    SECTION("Loading an empty sink throws") {
        MemorySink sink;
        sink.open_rw();
        Certificate loaded;
        REQUIRE_THROWS_AS(loaded.load(sink), error::cert::RuntimeError);
    }
}

// Error Handling Tests
TEST_CASE_METHOD(CertificateTestFixture, "Certificate Error Handling", "[certificate][errors]") {

    SECTION("Invalid operations throw appropriate exceptions") {
        Certificate cert;

        // These should throw runtime_error or invalid_argument
        REQUIRE_THROWS_AS(cert.set_version(Certificate::Version::invalid), std::invalid_argument);
        REQUIRE_THROWS_AS(cert.add_extension(NID_basic_constraints, nullptr), std::invalid_argument);
    }
}

// Swap Function Test
TEST_CASE_METHOD(CertificateTestFixture, "Certificate Swap", "[certificate][swap]") {

    SECTION("Swap function works correctly") {
        Certificate cert1;
        cert1.set_version(Certificate::Version::v3);
        cert1.set_serial(111);
        cert1.set_valid_since(0);
        cert1.set_valid_until(365);
        cert1.set_subject(*test_subject);
        cert1.set_issuer(*test_issuer);
        cert1.set_pubkey(*test_public_key);
        cert1.sign(*test_private_key, Digest::TYPE_SHA256);

        Certificate cert2;
        cert2.set_version(Certificate::Version::v2);
        cert2.set_serial(222);
        cert2.set_valid_since(0);
        cert2.set_valid_until(365);
        cert2.set_subject(*test_subject);
        cert2.set_issuer(*test_issuer);
        cert2.set_pubkey(*test_public_key);
        cert2.sign(*test_private_key, Digest::TYPE_SHA256);

        swap(cert1, cert2);

        REQUIRE(cert1.version() == Certificate::Version::v2);
        REQUIRE(cert1.serial() == 222);
        REQUIRE(cert2.version() == Certificate::Version::v3);
        REQUIRE(cert2.serial() == 111);
    }
}
TEST_CASE("Certificate accessors throw on a moved-from certificate", "[certificate][null]") {
    Certificate cert;
    Certificate other(std::move(cert));
    const Certificate& const_cert = cert;

    REQUIRE_THROWS_AS(cert.is_signed(), std::logic_error);
    REQUIRE_THROWS_AS(cert.is_self_signed(), std::logic_error);
    REQUIRE_THROWS_AS(cert.version(), std::logic_error);
    REQUIRE_THROWS_AS(cert.serial(), std::logic_error);
    REQUIRE_THROWS_AS(cert.serial_hex(), std::logic_error);
    REQUIRE_THROWS_AS(cert.pubkey(), std::logic_error);
    REQUIRE_THROWS_AS(const_cert.pubkey(), std::logic_error);
    REQUIRE_THROWS_AS(cert.subject(), std::logic_error);
    REQUIRE_THROWS_AS(const_cert.subject(), std::logic_error);
    REQUIRE_THROWS_AS(cert.issuer(), std::logic_error);
    REQUIRE_THROWS_AS(const_cert.issuer(), std::logic_error);
    auto bio = BioWrapper(BIO_new(BIO_s_mem()));
    REQUIRE(bio);
    REQUIRE_THROWS_AS(cert.print_ex(bio.get()), std::logic_error);
    REQUIRE_THROWS_AS(cert.print(), std::logic_error);

    // Setters and other operations already threw; keep them covered.
    auto key = PrivateKey::generate_ec();
    CertificateName name;
    REQUIRE_THROWS_AS(cert.set_version(Certificate::Version::v3), std::logic_error);
    REQUIRE_THROWS_AS(cert.set_valid_since(0), std::logic_error);
    REQUIRE_THROWS_AS(cert.set_valid_until(1), std::logic_error);
    REQUIRE_THROWS_AS(cert.set_pubkey(key), std::logic_error);
    REQUIRE_THROWS_AS(cert.set_subject(name), std::logic_error);
    REQUIRE_THROWS_AS(cert.set_issuer(name), std::logic_error);
    REQUIRE_THROWS_AS(cert.sign(key), std::logic_error);
    REQUIRE_THROWS_AS(cert.add_extension(NID_basic_constraints, "CA:FALSE"), std::logic_error);
    REQUIRE_THROWS_AS(cert.verify_signature(key), std::logic_error);
    REQUIRE_THROWS_AS(cert.matches_private_key(key), std::logic_error);

    // Queries that are defined for a null handle keep their answers.
    REQUIRE_FALSE(cert.has_handle());
    REQUIRE_FALSE(cert.has_required_fields());
}
