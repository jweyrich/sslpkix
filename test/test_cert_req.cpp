#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "sslpkix/iosink.h"
#include "sslpkix/x509/cert_name.h"
#include "sslpkix/x509/cert_req.h"
#include "sslpkix/x509/digest.h"
#include "sslpkix/x509/key.h"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <sstream>
#include <algorithm> // For std::equal
#include <memory> // For std::unique_ptr
#include <optional>
#include <vector>

using namespace sslpkix;

namespace {

// Whether `T::sign` and `T::matches_private_key` accept a `K`. Only a PrivateKey should do.
template <typename T, typename K>
concept signs_with = requires(T& object, const K& key) { object.sign(key); };

template <typename T, typename K>
concept matches_with = requires(const T& object, const K& key) { object.matches_private_key(key); };

} // namespace

struct CertificateRequestTestFixture {
    CertificateRequestTestFixture() = default;
    ~CertificateRequestTestFixture() = default;
    CertificateRequestTestFixture(const CertificateRequestTestFixture&) = delete;
    CertificateRequestTestFixture& operator=(const CertificateRequestTestFixture&) = delete;
    CertificateRequestTestFixture(CertificateRequestTestFixture&&) = delete;
    CertificateRequestTestFixture& operator=(CertificateRequestTestFixture&&) = delete;

    PrivateKey create_keypair(int bits = 512) {
        return PrivateKey::generate_rsa(bits);
    }

    CertificateName create_certificate_name() {
        CertificateName name;
        REQUIRE_NOTHROW(name.add_entry("C", "US"));
        REQUIRE_NOTHROW(name.add_entry("ST", "California"));
        REQUIRE_NOTHROW(name.add_entry("L", "San Francisco"));
        REQUIRE_NOTHROW(name.add_entry("O", "Test Organization"));
        REQUIRE_NOTHROW(name.add_entry("CN", "test.example.com"));
        return name;
    }
};

TEST_CASE("CertificateRequest Default Constructor", "[certificate_request][constructor]") {
    CertificateRequest req;

    SECTION("Default constructed request should be valid") {
        REQUIRE(req);
        REQUIRE(req.handle() != nullptr);
        REQUIRE(req.version() == CertificateRequest::Version::invalid);
    }
}

TEST_CASE("CertificateRequest Creation", "[certificate_request][creation]") {
    CertificateRequest req;

    SECTION("Create new certificate request") {
        REQUIRE(req);
        REQUIRE(req.handle() != nullptr);
    }

    SECTION("Set version after creation") {
        REQUIRE(req.set_version(CertificateRequest::Version::v1));
        REQUIRE(req.version() == CertificateRequest::Version::v1);
    }

    SECTION("Cannot set invalid version") {
        REQUIRE_THROWS_AS(req.set_version(CertificateRequest::Version::invalid), std::invalid_argument);
    }
}

TEST_CASE_METHOD(CertificateRequestTestFixture, "CertificateRequest Copy Operations", "[certificate_request][copy]") {
    CertificateRequest original;
    CertificateName subject = create_certificate_name();

    auto private_key = std::make_unique<PrivateKey>(create_keypair());
    auto public_key = std::make_unique<PublicKey>(private_key->public_key());

    REQUIRE(original.set_version(CertificateRequest::Version::v1));
    REQUIRE_NOTHROW(original.set_subject(subject));
    REQUIRE_NOTHROW(original.set_pubkey(*public_key));
    REQUIRE_NOTHROW(original.sign(*private_key, Digest::TYPE_SHA256));

    SECTION("Copy constructor") {
        CertificateRequest copy(original);

        REQUIRE(copy);
        REQUIRE(copy.handle() != nullptr);
        REQUIRE(copy.handle() != original.handle()); // Should be different handles
        REQUIRE(copy.version() == original.version());
    }

    SECTION("Copy constructor without a public key") {
        CertificateRequest empty;
        CertificateRequest empty_copy(empty);
        REQUIRE(empty_copy);
        REQUIRE(empty_copy.handle() != empty.handle());

        CertificateRequest unsigned_req;
        REQUIRE_NOTHROW(unsigned_req.set_subject(subject));
        CertificateRequest unsigned_copy(unsigned_req);
        REQUIRE(unsigned_copy);
        REQUIRE(unsigned_copy.handle() != unsigned_req.handle());
        REQUIRE(unsigned_copy.subject() == unsigned_req.subject());
    }

    SECTION("Copy constructor of an unsigned request") {
        CertificateRequest unsigned_req;
        REQUIRE(unsigned_req.set_version(CertificateRequest::Version::v1));
        REQUIRE_NOTHROW(unsigned_req.set_subject(subject));
        REQUIRE_NOTHROW(unsigned_req.set_pubkey(*public_key));
        STACK_OF(X509_EXTENSION)* exts = sk_X509_EXTENSION_new_null();
        REQUIRE(exts != nullptr);
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, nullptr, NID_basic_constraints, "CA:FALSE");
        REQUIRE(ext != nullptr);
        sk_X509_EXTENSION_push(exts, ext);
        REQUIRE_NOTHROW(unsigned_req.add_extensions(exts));
        sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);

        CertificateRequest copy(unsigned_req);
        REQUIRE(copy.handle() != unsigned_req.handle());
        REQUIRE(copy.version() == CertificateRequest::Version::v1);
        REQUIRE(copy.subject() == unsigned_req.subject());
        REQUIRE(copy.pubkey() == *public_key);
        STACK_OF(X509_EXTENSION)* copy_exts = X509_REQ_get_extensions(copy.handle());
        REQUIRE(copy_exts != nullptr);
        REQUIRE(sk_X509_EXTENSION_num(copy_exts) == 1);
        REQUIRE(OBJ_obj2nid(X509_EXTENSION_get_object(sk_X509_EXTENSION_value(copy_exts, 0))) == NID_basic_constraints);
        sk_X509_EXTENSION_pop_free(copy_exts, X509_EXTENSION_free);

        // The copy can be signed on its own, and the original stays unsigned.
        REQUIRE_NOTHROW(copy.sign(*private_key, Digest::TYPE_SHA256));
        REQUIRE(copy.verify_signature(*public_key));
        unsigned char* der = nullptr;
        REQUIRE(i2d_X509_REQ(unsigned_req.handle(), &der) < 0);
        OPENSSL_free(der);
    }

    SECTION("Copy constructor of a null request") {
        CertificateRequest null_req(nullptr);
        CertificateRequest copy(null_req);
        REQUIRE_FALSE(copy);
    }

    SECTION("Copy keeps a signed request byte for byte") {
        CertificateRequest copy(original);
        unsigned char* original_der = nullptr;
        unsigned char* copy_der = nullptr;
        const int original_len = i2d_X509_REQ(original.handle(), &original_der);
        const int copy_len = i2d_X509_REQ(copy.handle(), &copy_der);
        REQUIRE(original_len > 0);
        REQUIRE(copy_len == original_len);
        REQUIRE(std::equal(original_der, original_der + original_len, copy_der));
        OPENSSL_free(original_der);
        OPENSSL_free(copy_der);
    }

    SECTION("Copy assignment operator") {
        CertificateRequest copy;
        copy = original;

        REQUIRE(copy);
        REQUIRE(copy.handle() != nullptr);
        REQUIRE(copy.handle() != original.handle()); // Should be different handles
        REQUIRE(copy.version() == original.version());
    }

    SECTION("Self-assignment") {
        CertificateRequest req;

#ifdef __clang__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wself-assign-overloaded"
#endif

        req = req; // Self-assignment should be safe

#ifdef __clang__
#pragma clang diagnostic pop
#endif

        REQUIRE(req);
        REQUIRE(req.handle() != nullptr);
    }
}

TEST_CASE("CertificateRequest Move Operations", "[certificate_request][move]") {
    CertificateRequest original;
    REQUIRE(original.set_version(CertificateRequest::Version::v1));

    auto* original_handle = original.handle();
    auto original_version = original.version();

    SECTION("Move constructor") {
        CertificateRequest moved(std::move(original));

        REQUIRE(moved);
        REQUIRE(moved.handle() == original_handle);
        REQUIRE(moved.version() == original_version);
        REQUIRE_FALSE(original); // Original should be empty after move
    }

    SECTION("Move assignment operator") {
        CertificateRequest moved;
        moved = std::move(original);

        REQUIRE(moved);
        REQUIRE(moved.handle() == original_handle);
        REQUIRE(moved.version() == original_version);
        REQUIRE_FALSE(original); // Original should be empty after move
    }
}

TEST_CASE_METHOD(CertificateRequestTestFixture, "CertificateRequest Public Key Operations", "[certificate_request][pubkey]") {
    CertificateRequest req;

    // Test data members
    auto private_key = std::make_unique<PrivateKey>(create_keypair());
    auto public_key = std::make_unique<PublicKey>(private_key->public_key());

    SECTION("Set and get public key") {
        REQUIRE_NOTHROW(req.set_pubkey(*public_key));
        REQUIRE_NOTHROW(req.pubkey());

        const PublicKey retrieved = req.pubkey();
        REQUIRE(retrieved.handle() != nullptr);
        REQUIRE(retrieved == *public_key);
    }

    SECTION("The returned key has no private part, even when a PrivateKey was set") {
        REQUIRE_NOTHROW(req.set_pubkey(*private_key));
        // X509_REQ_set_pubkey keeps a reference to the key pair it was given.
        REQUIRE(detail::has_private_key(X509_REQ_get0_pubkey(req.handle())));

        PublicKey retrieved = req.pubkey();
        REQUIRE(retrieved == *private_key);
        REQUIRE_FALSE(detail::has_private_key(retrieved.handle()));
    }
}

TEST_CASE_METHOD(CertificateRequestTestFixture, "CertificateRequest Subject Operations", "[certificate_request][subject]") {
    SECTION("Set and get subject") {
        CertificateName subject = create_certificate_name();

        CertificateRequest req;
        REQUIRE_NOTHROW(req.set_subject(subject));

        const CertificateName& subject_copy = req.subject();
        REQUIRE(subject_copy.handle() != nullptr);

        // Test non-const access
        // CertificateName& mutable_subject = req.subject();
        // REQUIRE(mutable_subject.handle() != nullptr);
        CertificateName mutable_subject = req.subject();
        REQUIRE(mutable_subject.handle() != subject_copy.handle());
    }

    SECTION("Set subject from a const name") {
        const CertificateName subject = create_certificate_name();

        CertificateRequest req;
        REQUIRE_NOTHROW(req.set_subject(subject));
        REQUIRE(req.subject() == subject);
    }

    SECTION("Set subject from a moved-from name throws") {
        CertificateName subject = create_certificate_name();
        CertificateName other(std::move(subject));

        CertificateRequest req;
        REQUIRE_THROWS_AS(req.set_subject(subject), std::invalid_argument);
    }
}

TEST_CASE_METHOD(CertificateRequestTestFixture, "CertificateRequest Signing Operations", "[certificate_request][signing]") {
    CertificateRequest req;
    CertificateName subject = create_certificate_name();

    auto private_key = std::make_unique<PrivateKey>(create_keypair());
    auto public_key = std::make_unique<PublicKey>(private_key->public_key());

    REQUIRE(req.set_version(CertificateRequest::Version::v1));
    REQUIRE_NOTHROW(req.set_pubkey(*public_key));
    REQUIRE_NOTHROW(req.set_subject(subject));

    SECTION("Sign certificate request with default digest") {
        REQUIRE_NOTHROW(req.sign(*private_key));
        REQUIRE(X509_REQ_get_signature_nid(req.handle()) == NID_sha256WithRSAEncryption);
    }

    SECTION("Sign certificate request with specific digest") {
        REQUIRE_NOTHROW(req.sign(*private_key, Digest::TYPE_SHA256));
    }

    SECTION("Cannot sign invalid request") {
        CertificateRequest invalid_req;
        REQUIRE_THROWS_AS(invalid_req.sign(*private_key), std::runtime_error);
    }

    SECTION("Verify signature after signing") {
        REQUIRE_NOTHROW(req.sign(*private_key));
        REQUIRE(req.verify_signature(*public_key));
    }

    SECTION("Check private key correspondence") {
        REQUIRE_NOTHROW(req.sign(*private_key));
        REQUIRE(req.matches_private_key(*private_key));
    }
}

TEST_CASE_METHOD(CertificateRequestTestFixture, "CertificateRequest signs with non-RSA keys", "[certificate_request][signing]") {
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
    auto public_key = std::make_unique<PublicKey>(private_key.public_key());

    CertificateRequest req;
    CertificateName subject = create_certificate_name();
    REQUIRE(req.set_version(CertificateRequest::Version::v1));
    REQUIRE_NOTHROW(req.set_pubkey(*public_key));
    REQUIRE_NOTHROW(req.set_subject(subject));

    REQUIRE_NOTHROW(req.sign(private_key, digest));
    REQUIRE(req.verify_signature(*public_key));
    REQUIRE(X509_REQ_get_signature_nid(req.handle()) == expected_sig_nid);
}

TEST_CASE("CertificateRequest Extensions", "[certificate_request][extensions]") {
    CertificateRequest req;

    SECTION("Add extensions") {
        // Create a simple extension stack for testing
        STACK_OF(X509_EXTENSION)* exts = sk_X509_EXTENSION_new_null();

        // Add a basic constraint extension
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, nullptr, NID_basic_constraints, "CA:FALSE");
        if (ext) {
            sk_X509_EXTENSION_push(exts, ext);
            REQUIRE_NOTHROW(req.add_extensions(exts));
        }

        sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
    }

    SECTION("Can add extensions to default constructed request") {
        CertificateRequest invalid_req;
        STACK_OF(X509_EXTENSION)* exts = sk_X509_EXTENSION_new_null();

        REQUIRE_NOTHROW(invalid_req.add_extensions(exts));

        sk_X509_EXTENSION_free(exts);
    }
}

TEST_CASE_METHOD(CertificateRequestTestFixture, "CertificateRequest Verification Operations", "[certificate_request][verification]") {
    auto private_key = std::make_unique<PrivateKey>(create_keypair());
    auto public_key = std::make_unique<PublicKey>(private_key->public_key());

    CertificateName subject = create_certificate_name();
    CertificateRequest req;
    REQUIRE_NOTHROW(req.set_version(CertificateRequest::Version::v1));
    REQUIRE_NOTHROW(req.set_pubkey(*public_key));
    REQUIRE_NOTHROW(req.set_subject(subject));
    REQUIRE_NOTHROW(req.sign(*private_key));

    SECTION("Verify signature with correct key") {
        REQUIRE(req.verify_signature(*public_key));
    }

    SECTION("Check private key with correct key") {
        REQUIRE(req.matches_private_key(*private_key));
    }

    SECTION("Signing and matching require a PrivateKey") {
        static_assert(signs_with<CertificateRequest, PrivateKey>);
        static_assert(!signs_with<CertificateRequest, PublicKey>);
        static_assert(matches_with<CertificateRequest, PrivateKey>);
        static_assert(!matches_with<CertificateRequest, PublicKey>);
    }

#ifndef OPENSSL_NO_EC
    SECTION("Key of a different type does not match request") {
        auto ec_key = PrivateKey::generate_ec(traits::EC::KeyGroup::P256);
        REQUIRE_NOTHROW(req.matches_private_key(ec_key));
        REQUIRE_FALSE(req.matches_private_key(ec_key));
    }
#endif

    SECTION("Verification fails on default constructed request") {
        CertificateRequest default_req;
        REQUIRE_FALSE(default_req.verify_signature(*public_key));
        REQUIRE_FALSE(default_req.matches_private_key(*private_key));
    }
}

TEST_CASE_METHOD(CertificateRequestTestFixture, "CertificateRequest IO Operations", "[certificate_request][io]") {
    CertificateRequest req;
    CertificateName subject = create_certificate_name();

    auto private_key = std::make_unique<PrivateKey>(create_keypair());
    auto public_key = std::make_unique<PublicKey>(private_key->public_key());

    REQUIRE_NOTHROW(req.set_version(CertificateRequest::Version::v1));
    REQUIRE_NOTHROW(req.set_pubkey(*public_key));
    REQUIRE_NOTHROW(req.set_subject(subject));
    REQUIRE_NOTHROW(req.sign(*private_key));

    SECTION("Save certificate request") {
        MemorySink sink;
        sink.open_rw();

        REQUIRE_NOTHROW(req.save(sink));

        // Verify that data was written
        char* data;
        long len = BIO_get_mem_data(sink.handle(), &data);
        REQUIRE(len > 0);
    }

    SECTION("Saved output is exactly the PEM encoding, with no text dump") {
        MemorySink sink;
        sink.open_rw();
        REQUIRE_NOTHROW(req.save(sink));
        const std::string saved = sink.read_all();

        REQUIRE(saved.rfind("-----BEGIN CERTIFICATE REQUEST-----\n", 0) == 0);

        MemorySink expected;
        expected.open_rw();
        REQUIRE(PEM_write_bio_X509_REQ(expected.handle(), req.handle()) == 1);
        REQUIRE(saved == expected.read_all());
    }

    SECTION("Cannot save invalid request") {
        CertificateRequest invalid_req;
        MemorySink sink;
        sink.open_rw();

        REQUIRE_THROWS_AS(invalid_req.save(sink), std::runtime_error);
    }

    SECTION("Load and save round trip") {
        // First save the request
        MemorySink save_sink;
        save_sink.open_rw();
        REQUIRE_NOTHROW(req.save(save_sink));

        // Get the saved data
        char* data;
        long len = BIO_get_mem_data(save_sink.handle(), &data);

        // Create a new BIO with the saved data for loading
        MemorySink load_sink;
        load_sink.open_ro(data, static_cast<int>(len));

        // Load into a new certificate request
        CertificateRequest loaded_req;
        REQUIRE_NOTHROW(loaded_req.load(load_sink));

        // Verify the loaded request
        REQUIRE(loaded_req);
        REQUIRE(loaded_req.version() == req.version());
    }
}

TEST_CASE_METHOD(CertificateRequestTestFixture, "CertificateRequest converts to and from PEM strings and DER", "[certificate_request][io][der]") {
    CertificateRequest req;
    auto private_key = create_keypair();
    REQUIRE_NOTHROW(req.set_version(CertificateRequest::Version::v1));
    REQUIRE_NOTHROW(req.set_pubkey(private_key.public_key()));
    REQUIRE_NOTHROW(req.set_subject(create_certificate_name()));
    REQUIRE_NOTHROW(req.sign(private_key));

    // The request encoded by OpenSSL directly, to compare against the library.
    const int length = i2d_X509_REQ(req.handle(), nullptr);
    REQUIRE(length > 0);
    std::vector<unsigned char> expected_der(static_cast<size_t>(length));
    unsigned char* p = expected_der.data();
    REQUIRE(i2d_X509_REQ(req.handle(), &p) == length);

    SECTION("to_pem returns what save writes") {
        MemorySink sink;
        sink.open_rw();
        REQUIRE_NOTHROW(req.save(sink));
        REQUIRE(req.to_pem() == sink.read_all());
    }

    SECTION("from_memory reads a PEM string") {
        CertificateRequest loaded = CertificateRequest::from_memory(req.to_pem());
        REQUIRE(loaded.to_der() == expected_der);
        REQUIRE(loaded.verify_signature(private_key));
    }

    SECTION("to_der returns the DER encoding") {
        REQUIRE(req.to_der() == expected_der);
    }

    SECTION("from_der reads the DER encoding") {
        CertificateRequest from_vector = CertificateRequest::from_der(expected_der);
        REQUIRE(from_vector.to_der() == expected_der);
        REQUIRE(from_vector.verify_signature(private_key));

        CertificateRequest from_pointer = CertificateRequest::from_der(expected_der.data(), static_cast<long>(expected_der.size()));
        REQUIRE(from_pointer.to_der() == expected_der);
    }

    SECTION("from_der rejects bytes after the request") {
        std::vector<unsigned char> der = expected_der;
        der.push_back(0x00);
        REQUIRE_THROWS_AS(CertificateRequest::from_der(der), error::cert_req::RuntimeError);
    }

    SECTION("from_der and from_memory reject empty and invalid input") {
        REQUIRE_THROWS_AS(CertificateRequest::from_der(std::vector<unsigned char>()), error::cert_req::InvalidArgumentError);
        REQUIRE_THROWS_AS(CertificateRequest::from_der(nullptr, 10), error::cert_req::InvalidArgumentError);
        const unsigned char garbage[] = {0x30, 0x03, 0x02, 0x01, 0x00};
        REQUIRE_THROWS_AS(CertificateRequest::from_der(garbage, sizeof(garbage)), error::cert_req::RuntimeError);

        REQUIRE_THROWS_AS(CertificateRequest::from_memory(""), error::iosink::InvalidArgumentError);
        REQUIRE_THROWS_AS(CertificateRequest::from_memory("not a request"), error::cert_req::RuntimeError);
    }

    SECTION("An unsigned request cannot be encoded") {
        CertificateRequest unsigned_req;
        REQUIRE_THROWS_AS(unsigned_req.to_pem(), error::cert_req::RuntimeError);
        REQUIRE_THROWS_AS(unsigned_req.to_der(), error::cert_req::RuntimeError);
    }

    SECTION("A request with a null handle throws") {
        CertificateRequest null_req(nullptr);
        REQUIRE_THROWS_AS(null_req.to_pem(), error::cert_req::LogicError);
        REQUIRE_THROWS_AS(null_req.to_der(), error::cert_req::LogicError);
    }
}

TEST_CASE_METHOD(CertificateRequestTestFixture, "CertificateRequest Complete Workflow", "[certificate_request][workflow]") {
    SECTION("Complete certificate request creation workflow") {
        CertificateRequest req;
        CertificateName subject = create_certificate_name();

        auto private_key = std::make_unique<PrivateKey>(create_keypair());
        auto public_key = std::make_unique<PublicKey>(private_key->public_key());

        // Step 1: Set version
        REQUIRE_NOTHROW(req.set_version(CertificateRequest::Version::v1));
        REQUIRE(req.version() == CertificateRequest::Version::v1);

        // Step 2: Set subject
        REQUIRE_NOTHROW(req.set_subject(subject));

        // Step 3: Set public key
        REQUIRE_NOTHROW(req.set_pubkey(*public_key));

        // Step 4: Sign the request
        REQUIRE_NOTHROW(req.sign(*private_key, Digest::TYPE_SHA256));

        // Step 5: Verify the request
        REQUIRE(req.verify_signature(*public_key));
        REQUIRE(req.matches_private_key(*private_key));

        // Step 6: Save the request
        MemorySink sink;
        sink.open_rw();
        REQUIRE_NOTHROW(req.save(sink));
    }
}

TEST_CASE_METHOD(CertificateRequestTestFixture, "CertificateRequest Error Handling", "[certificate_request][error_handling]") {
    SECTION("Operations on uninitialized request should fail gracefully") {
        CertificateRequest req{nullptr};
        CertificateName subject = create_certificate_name();

        auto private_key = std::make_unique<PrivateKey>(create_keypair());
        auto public_key = std::make_unique<PublicKey>(private_key->public_key());

        REQUIRE_FALSE(req);
        REQUIRE(req.handle() == nullptr);
        REQUIRE_THROWS_AS(req.set_version(CertificateRequest::Version::v1), std::logic_error);
        REQUIRE_THROWS_AS(req.set_pubkey(*public_key), std::logic_error);
        REQUIRE_THROWS_AS(req.set_subject(subject), std::logic_error);
        REQUIRE_THROWS_AS(req.sign(*private_key), std::logic_error);
        REQUIRE_THROWS_AS(req.verify_signature(*public_key), std::logic_error);
        REQUIRE_THROWS_AS(req.matches_private_key(*private_key), std::logic_error);
    }
}
TEST_CASE("CertificateRequest accessors throw on a null handle", "[certificate_request][null]") {
    auto require_accessors_throw = [](CertificateRequest& req) {
        const CertificateRequest& const_req = req;
        REQUIRE_THROWS_AS(req.version(), std::logic_error);
        REQUIRE_THROWS_AS(req.pubkey(), std::logic_error);
        REQUIRE_THROWS_AS(const_req.pubkey(), std::logic_error);
        REQUIRE_THROWS_AS(req.subject(), std::logic_error);
        REQUIRE_THROWS_AS(const_req.subject(), std::logic_error);
        auto bio = BioWrapper(BIO_new(BIO_s_mem()));
        REQUIRE(bio);
        REQUIRE_THROWS_AS(req.print_ex(bio.get()), std::logic_error);
        REQUIRE_THROWS_AS(req.print(), std::logic_error);

        // Setters and other operations already threw; keep them covered.
        auto key = PrivateKey::generate_ec();
        CertificateName name;
        REQUIRE_THROWS_AS(req.set_version(CertificateRequest::Version::v1), std::logic_error);
        REQUIRE_THROWS_AS(req.set_pubkey(key), std::logic_error);
        REQUIRE_THROWS_AS(req.set_subject(name), std::logic_error);
        REQUIRE_THROWS_AS(req.sign(key), std::logic_error);
        REQUIRE_THROWS_AS(req.verify_signature(key), std::logic_error);
        REQUIRE_THROWS_AS(req.matches_private_key(key), std::logic_error);
    };

    SECTION("Moved-from request") {
        CertificateRequest req;
        CertificateRequest other(std::move(req));
        require_accessors_throw(req);
    }

    SECTION("Request constructed from nullptr") {
        CertificateRequest req(nullptr);
        require_accessors_throw(req);
    }

    SECTION("Load from a sink that is not open throws") {
        CertificateRequest req(nullptr);
        MemorySink sink;
        REQUIRE_THROWS_AS(req.load(sink), std::invalid_argument);
    }

    SECTION("Save to a sink that is not open throws") {
        CertificateRequest req;
        MemorySink sink;
        REQUIRE_THROWS_AS(req.save(sink), std::invalid_argument);
    }
}
