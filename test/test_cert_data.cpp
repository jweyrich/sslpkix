// Tests against the certificate chain in test/data, made by test/data/generate.sh.
// The leaf has what the certificates built in the other tests lack: a 128-bit
// serial, a UTF-8 subject without a commonName, and an intermediate issuer.

#include <catch2/catch_test_macros.hpp>

#include "sslpkix/iosink.h"
#include "sslpkix/x509/cert.h"
#include "sslpkix/x509/cert_name.h"
#include "sslpkix/x509/cert_store.h"

#include <openssl/asn1.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <fstream>
#include <iterator>
#include <string>
#include <vector>

using namespace sslpkix;

namespace {

std::string data_path(const char* name) {
    return std::string(SSLPKIX_TEST_DATA_DIR) + "/" + name;
}

std::string read_file(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    REQUIRE(file.good());
    return std::string((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
}

Certificate load_cert(const char* name) {
    FileSink sink;
    sink.open(data_path(name), "r");
    Certificate cert;
    cert.load(sink);
    return cert;
}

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

const std::string kSaoPaulo = "S\xC3\xA3o Paulo"; // "São Paulo"
const std::string kOrganization = "Com\xC3\xA9rcio Exemplo Ltda."; // "Comércio Exemplo Ltda."
const std::string kOrganizationalUnit = "Tecnologia da Informa\xC3\xA7\xC3\xA3o"; // "Tecnologia da Informação"

} // namespace

TEST_CASE("A certificate chain from test/data", "[certificate][data]") {
    Certificate root = load_cert("root-ca.pem");
    Certificate intermediate = load_cert("intermediate-ca.pem");
    Certificate leaf = load_cert("leaf.pem");

    SECTION("load reads every certificate in the chain") {
        REQUIRE(root.has_handle());
        REQUIRE(intermediate.has_handle());
        REQUIRE(leaf.has_handle());
        REQUIRE(leaf.version() == Certificate::Version::v3);
    }

    SECTION("save writes back the same PEM that was loaded") {
        MemorySink sink;
        sink.open_rw();
        leaf.save(sink);
        REQUIRE(sink.read_all() == read_file(data_path("leaf.pem")));
    }

    SECTION("The 128-bit serial is available through serial_hex") {
        REQUIRE(leaf.serial_hex() == "9A3B00112233445566778899AABBCCDD");
        REQUIRE_THROWS_AS(leaf.serial(), error::cert::OverflowError);
    }

    SECTION("The UTF-8 subject without a commonName reads back as UTF-8") {
        const CertificateName subject = leaf.subject();
        REQUIRE(subject.common_name().empty());
        REQUIRE(subject.country() == "BR");
        REQUIRE(subject.state() == kSaoPaulo);
        REQUIRE(subject.locality() == kSaoPaulo);
        REQUIRE(subject.organization() == kOrganization);
        REQUIRE(subject.organizational_unit() == kOrganizationalUnit);
    }

    SECTION("The leaf names the intermediate as its issuer") {
        REQUIRE(leaf.issuer() == intermediate.subject());
        REQUIRE(intermediate.issuer() == root.subject());
        REQUIRE(leaf.issuer().common_name() == "sslpkix Test Intermediate CA");
    }

    SECTION("The leaf AKID matches the intermediate SKID") {
        const ASN1_OCTET_STRING* akid = X509_get0_authority_key_id(leaf.handle());
        const ASN1_OCTET_STRING* skid = X509_get0_subject_key_id(intermediate.handle());
        REQUIRE(akid != nullptr);
        REQUIRE(skid != nullptr);
        REQUIRE(ASN1_OCTET_STRING_cmp(akid, skid) == 0);
    }

    SECTION("A copy is identical to the original") {
        Certificate copy(leaf);
        REQUIRE(copy.handle() != leaf.handle());
        REQUIRE(to_der(copy) == to_der(leaf));
        REQUIRE(copy.serial_hex() == leaf.serial_hex());
        REQUIRE(copy.subject() == leaf.subject());

        Certificate assigned;
        assigned = leaf;
        REQUIRE(to_der(assigned) == to_der(leaf));
    }

    SECTION("Each signature verifies with the issuer's public key") {
        REQUIRE(root.verify_signature(root.pubkey()));
        REQUIRE(intermediate.verify_signature(root.pubkey()));
        REQUIRE(leaf.verify_signature(intermediate.pubkey()));
        REQUIRE_FALSE(leaf.verify_signature(root.pubkey()));
    }

    SECTION("CertificateVerifier verifies the leaf through the intermediate") {
        CertificateVerifier verifier;
        REQUIRE(verifier.store().add_trusted_cert(root));

        REQUIRE_FALSE(verifier.verify(leaf));
        REQUIRE(verifier.last_error() == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);

        STACK_OF(X509)* untrusted = sk_X509_new_null();
        REQUIRE(untrusted != nullptr);
        REQUIRE(sk_X509_push(untrusted, intermediate.handle()) > 0);
        const bool verified = verifier.verify(leaf, 0, X509_PURPOSE_SSL_SERVER, untrusted);
        const int error = verifier.last_error();
        sk_X509_free(untrusted); // The stack does not own the certificate.

        REQUIRE(verified);
        REQUIRE(error == X509_V_OK);
    }

    SECTION("A copy verifies like the original") {
        Certificate copy(leaf);
        CertificateVerifier verifier;
        REQUIRE(verifier.store().add_trusted_cert(root));
        REQUIRE(verifier.store().add_trusted_cert(intermediate));
        REQUIRE(verifier.verify(copy));
    }
}

TEST_CASE("Certificates convert to and from PEM strings and DER", "[certificate][data][der]") {
    const std::string pem = read_file(data_path("leaf.pem"));
    Certificate leaf = load_cert("leaf.pem");

    SECTION("to_pem returns the PEM that was loaded") {
        REQUIRE(leaf.to_pem() == pem);
    }

    SECTION("from_memory reads a PEM string") {
        Certificate cert = Certificate::from_memory(pem);
        REQUIRE(cert == leaf);
        REQUIRE(to_der(cert) == to_der(leaf));
    }

    SECTION("to_der returns the DER encoding") {
        REQUIRE(leaf.to_der() == to_der(leaf));
    }

    SECTION("from_der reads the DER encoding") {
        const std::vector<unsigned char> der = to_der(leaf);
        Certificate from_vector = Certificate::from_der(der);
        REQUIRE(from_vector == leaf);
        REQUIRE(from_vector.to_der() == der);

        Certificate from_pointer = Certificate::from_der(der.data(), static_cast<long>(der.size()));
        REQUIRE(from_pointer == leaf);
    }

    SECTION("from_der rejects bytes after the certificate") {
        std::vector<unsigned char> der = to_der(leaf);
        der.push_back(0x00);
        REQUIRE_THROWS_AS(Certificate::from_der(der), error::cert::RuntimeError);
    }

    SECTION("from_der and from_memory reject empty and invalid input") {
        REQUIRE_THROWS_AS(Certificate::from_der(std::vector<unsigned char>()), error::cert::InvalidArgumentError);
        REQUIRE_THROWS_AS(Certificate::from_der(nullptr, 10), error::cert::InvalidArgumentError);
        const unsigned char garbage[] = {0x30, 0x03, 0x02, 0x01, 0x00};
        REQUIRE_THROWS_AS(Certificate::from_der(garbage, sizeof(garbage)), error::cert::RuntimeError);

        REQUIRE_THROWS_AS(Certificate::from_memory(""), error::iosink::InvalidArgumentError);
        REQUIRE_THROWS_AS(Certificate::from_memory("not a certificate"), error::cert::RuntimeError);
    }

    SECTION("An unsigned certificate cannot be encoded") {
        Certificate unsigned_cert;
        REQUIRE_THROWS_AS(unsigned_cert.to_pem(), error::cert::RuntimeError);
        REQUIRE_THROWS_AS(unsigned_cert.to_der(), error::cert::RuntimeError);
    }

    SECTION("A moved-from certificate throws") {
        Certificate other(std::move(leaf));
        REQUIRE_THROWS_AS(leaf.to_pem(), error::cert::LogicError);
        REQUIRE_THROWS_AS(leaf.to_der(), error::cert::LogicError);
    }
}
