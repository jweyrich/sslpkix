#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_template_test_macros.hpp>

#include "sslpkix/bio_wrapper.h"
#include "sslpkix/x509/cert.h"
#include "sslpkix/x509/cert_name.h"

#include <openssl/x509.h>
#include <openssl/x509.h>
#include <openssl/bio.h>
#include <cstdio>
#include <memory>
#include <string>
#include <unordered_set>
#include <unordered_map>

using namespace sslpkix;

struct CertificateNameTestFixture {
    CertificateNameTestFixture() = default;
    ~CertificateNameTestFixture() = default;
    CertificateNameTestFixture(const CertificateNameTestFixture&) = delete;
    CertificateNameTestFixture& operator=(const CertificateNameTestFixture&) = delete;
    CertificateNameTestFixture(CertificateNameTestFixture&&) = delete;
    CertificateNameTestFixture& operator=(CertificateNameTestFixture&&) = delete;

    // Helper to create a populated certificate name
    CertificateName createTestName() {
        CertificateName name;
        REQUIRE_NOTHROW(name.set_common_name("Test User"));
        REQUIRE_NOTHROW(name.set_country("US"));
        REQUIRE_NOTHROW(name.set_state("California"));
        REQUIRE_NOTHROW(name.set_locality("San Francisco"));
        REQUIRE_NOTHROW(name.set_organization("Test Org"));
        REQUIRE_NOTHROW(name.set_organizational_unit("Test Unit"));
        REQUIRE_NOTHROW(name.set_email("test@example.com"));
        return name;
    }

    // Helper to create a minimal certificate name
    CertificateName createMinimalName() {
        CertificateName name;
        REQUIRE_NOTHROW(name.set_common_name("Minimal User"));
        return name;
    }
};

TEST_CASE_METHOD(CertificateNameTestFixture, "CertificateName default construction", "[CertificateName][constructor]") {
    CertificateName name;

    SECTION("Default constructed name is valid") {
        REQUIRE(name);
        REQUIRE(name.handle() != nullptr);
        REQUIRE(name.entry_count() == 0);
    }
}

TEST_CASE_METHOD(CertificateNameTestFixture, "CertificateName creation and basic operations", "[CertificateName][creation]") {
    CertificateName name;

    SECTION("Create new certificate name") {
        REQUIRE(name);
        REQUIRE(name.handle() != nullptr);
        REQUIRE(name.entry_count() == 0);
    }
}

TEST_CASE_METHOD(CertificateNameTestFixture, "CertificateName copy_of", "[CertificateName][constructor]") {
    SECTION("Copies the name and leaves the caller's handle alone") {
        X509_NAME* raw_name = X509_NAME_new();
        REQUIRE(raw_name != nullptr);
        REQUIRE(X509_NAME_add_entry_by_txt(raw_name, "CN", MBSTRING_UTF8,
                                           reinterpret_cast<const unsigned char*>("copy.example.com"), -1, -1, 0) == 1);

        {
            CertificateName name = CertificateName::copy_of(raw_name);
            REQUIRE(name);
            REQUIRE(name.handle() != raw_name);
            REQUIRE(name.common_name() == "copy.example.com");

            // The copy is independent of the original.
            REQUIRE_NOTHROW(name.set_country("BR"));
            REQUIRE(X509_NAME_get_index_by_NID(raw_name, NID_countryName, -1) == -1);
        }

        // The caller still owns, and must free, the original.
        REQUIRE(X509_NAME_entry_count(raw_name) == 1);
        X509_NAME_free(raw_name);
    }

    SECTION("A copy outlives the certificate it came from") {
        CertificateName subject;
        {
            Certificate cert;
            CertificateName name;
            name.set_common_name("outlives.example.com");
            cert.set_subject(name);
            subject = cert.subject();
        }
        REQUIRE(subject.common_name() == "outlives.example.com");
    }

    SECTION("Null handle throws") {
        REQUIRE_THROWS_AS(CertificateName::copy_of(nullptr), error::cert_name::InvalidArgumentError);
    }
}

TEST_CASE_METHOD(CertificateNameTestFixture, "CertificateName copy operations", "[CertificateName][copy]") {
    auto original = createTestName();

    SECTION("Copy constructor") {
        CertificateName copy(original);

        REQUIRE(copy);
        REQUIRE(copy.handle() != original.handle()); // Different handles
        REQUIRE(copy == original); // But equal content
        REQUIRE(copy.common_name() == original.common_name());
        REQUIRE(copy.country() == original.country());
    }

    SECTION("Copy assignment") {
        CertificateName copy;
        copy = original;

        REQUIRE(copy);
        REQUIRE(copy.handle() != original.handle());
        REQUIRE(copy == original);
        REQUIRE(copy.common_name() == original.common_name());
    }

    SECTION("Self assignment") {
        auto& self_ref = original;
        original = self_ref;

        REQUIRE(original);
        REQUIRE(original.common_name() == "Test User");
    }

    SECTION("Copy from empty name") {
        CertificateName empty;
        CertificateName copy(empty);

        REQUIRE(copy);
        REQUIRE(copy.handle() != nullptr);
    }
}

TEST_CASE_METHOD(CertificateNameTestFixture, "CertificateName move operations", "[CertificateName][move]") {
    SECTION("Move constructor") {
        auto original = createTestName();
        X509_NAME* original_handle = original.handle();

        CertificateName moved(std::move(original));

        REQUIRE(moved);
        REQUIRE(moved.handle() == original_handle);
        REQUIRE(moved.common_name() == "Test User");

        // Original should be in valid but unspecified state
        // We can't guarantee what state it's in after move
    }

    SECTION("Move assignment") {
        auto original = createTestName();
        X509_NAME* original_handle = original.handle();

        CertificateName moved;
        moved = std::move(original);

        REQUIRE(moved);
        REQUIRE(moved.handle() == original_handle);
        REQUIRE(moved.common_name() == "Test User");
    }
}

TEST_CASE_METHOD(CertificateNameTestFixture, "CertificateName field operations", "[CertificateName][fields]") {
    CertificateName name;

    SECTION("Add entries by NID") {
        REQUIRE_NOTHROW(name.add_entry_by_nid(NID_commonName, "John Doe"));
        REQUIRE_NOTHROW(name.add_entry_by_nid(NID_countryName, "US"));

        REQUIRE(name.entry_count() == 2);
        REQUIRE(name.get_entry_value(NID_commonName) == "John Doe");
        REQUIRE(name.get_entry_value(NID_countryName) == "US");
    }

    SECTION("Add entries by text") {
        REQUIRE_NOTHROW(name.add_entry_by_txt("CN", "Jane Doe"));
        REQUIRE_NOTHROW(name.add_entry_by_txt("C", "CA"));

        REQUIRE(name.entry_count() == 2);
        REQUIRE(name.get_entry_value(NID_commonName) == "Jane Doe");
        REQUIRE(name.get_entry_value(NID_countryName) == "CA");
    }

    SECTION("Legacy add_entry methods") {
        REQUIRE_NOTHROW(name.add_entry(NID_commonName, "Legacy User"));
        REQUIRE_NOTHROW(name.add_entry("C", "DE"));

        REQUIRE(name.entry_count() == 2);
        REQUIRE(name.entry_value(NID_commonName) == "Legacy User");
        REQUIRE(name.get_entry_value(NID_countryName) == "DE");
    }
}

TEST_CASE_METHOD(CertificateNameTestFixture, "CertificateName field accessors", "[CertificateName][accessors]") {
    SECTION("Field getters") {
        auto name = createTestName();
        REQUIRE(name.common_name() == "Test User");
        REQUIRE(name.country() == "US");
        REQUIRE(name.state() == "California");
        REQUIRE(name.locality() == "San Francisco");
        REQUIRE(name.organization() == "Test Org");
        REQUIRE(name.organizational_unit() == "Test Unit");
        REQUIRE(name.email() == "test@example.com");
    }

    SECTION("Empty fields return empty strings") {
        CertificateName empty_name;
        REQUIRE(empty_name.common_name().empty());
        REQUIRE(empty_name.country().empty());
        REQUIRE(empty_name.state().empty());
        REQUIRE(empty_name.locality().empty());
        REQUIRE(empty_name.organization().empty());
        REQUIRE(empty_name.organizational_unit().empty());
        REQUIRE(empty_name.email().empty());
    }

    SECTION("Field setters") {
        CertificateName name;
        REQUIRE_NOTHROW(name.set_common_name("New User"));
        REQUIRE_NOTHROW(name.set_country("GB"));
        REQUIRE_NOTHROW(name.set_state("England"));
        REQUIRE_NOTHROW(name.set_locality("London"));
        REQUIRE_NOTHROW(name.set_organization("New Org"));
        REQUIRE_NOTHROW(name.set_organizational_unit("New Unit"));
        REQUIRE_NOTHROW(name.set_email("new@example.com"));

        REQUIRE(name.common_name() == "New User");
        REQUIRE(name.country() == "GB");
        REQUIRE(name.state() == "England");
        REQUIRE(name.locality() == "London");
        REQUIRE(name.organization() == "New Org");
        REQUIRE(name.organizational_unit() == "New Unit");
        REQUIRE(name.email() == "new@example.com");
    }
}

TEST_CASE_METHOD(CertificateNameTestFixture, "CertificateName entry operations", "[CertificateName][entries]") {
    auto name = createTestName();

    SECTION("Entry count") {
        REQUIRE(name.entry_count() == 7); // All fields we set
    }

    SECTION("Find entry by NID") {
        int cn_index = name.find_entry_by_nid(NID_commonName);
        REQUIRE(cn_index >= 0);

        int nonexistent_index = name.find_entry_by_nid(NID_serialNumber);
        REQUIRE(nonexistent_index == -1);
    }

    SECTION("Legacy find_entry method") {
        int cn_index = name.find_entry(NID_commonName);
        REQUIRE(cn_index >= 0);
    }

    SECTION("Get entry by index") {
        int cn_index = name.find_entry_by_nid(NID_commonName);
        X509_NAME_ENTRY* entry = name.get_entry(cn_index);
        REQUIRE(entry != nullptr);

        // Legacy method
        X509_NAME_ENTRY* entry2 = name.entry(cn_index);
        REQUIRE(entry2 == entry);
    }

    SECTION("Get entry value with buffer") {
        char buffer[256];
        int result = name.get_entry_value(NID_commonName, buffer, sizeof(buffer));
        REQUIRE(result > 0);
        REQUIRE(std::string(buffer) == "Test User");

        // Legacy method
        int result2 = name.entry_value(NID_commonName, buffer, sizeof(buffer));
        REQUIRE(result2 > 0);
        REQUIRE(std::string(buffer) == "Test User");
    }
}

TEST_CASE_METHOD(CertificateNameTestFixture, "CertificateName non-ASCII values", "[CertificateName][utf8]") {
    const std::string sao_paulo = "S\xC3\xA3o Paulo"; // "São Paulo", 10 bytes of UTF-8
    const std::string tokyo = "\xE6\x9D\xB1\xE4\xBA\xAC"; // "東京", 6 bytes of UTF-8

    SECTION("UTF-8 values round-trip through the setters and getters") {
        CertificateName name;
        REQUIRE_NOTHROW(name.set_locality(sao_paulo));
        REQUIRE_NOTHROW(name.add_entry_by_txt("CN", tokyo));
        REQUIRE(name.locality() == sao_paulo);
        REQUIRE(name.common_name() == tokyo);
    }

    SECTION("UTF-8 values are stored as the original bytes, not double-encoded") {
        CertificateName name;
        name.set_locality(sao_paulo);
        X509_NAME_ENTRY* entry = name.get_entry(name.find_entry_by_nid(NID_localityName));
        REQUIRE(entry != nullptr);
        const ASN1_STRING* data = X509_NAME_ENTRY_get_data(entry);
        REQUIRE(ASN1_STRING_type(data) == V_ASN1_UTF8STRING);
        const std::string stored(reinterpret_cast<const char*>(ASN1_STRING_get0_data(data)), ASN1_STRING_length(data));
        REQUIRE(stored == sao_paulo);
    }

    SECTION("ASCII values keep their narrow string type") {
        CertificateName name;
        name.set_country("BR");
        X509_NAME_ENTRY* entry = name.get_entry(name.find_entry_by_nid(NID_countryName));
        REQUIRE(entry != nullptr);
        REQUIRE(ASN1_STRING_type(X509_NAME_ENTRY_get_data(entry)) == V_ASN1_PRINTABLESTRING);
        REQUIRE(name.country() == "BR");
    }

    SECTION("BMPString values are returned as UTF-8") {
        // "東京" as big-endian UCS-2, the way a loaded certificate may carry it
        const unsigned char bmp[] = {0x67, 0x71, 0x4E, 0xAC};
        CertificateName name;
        REQUIRE(X509_NAME_add_entry_by_NID(name.handle(), NID_commonName, V_ASN1_BMPSTRING, bmp, sizeof(bmp), -1, 0) == 1);
        REQUIRE(name.common_name() == tokyo);
    }

    SECTION("The buffer overload returns UTF-8") {
        CertificateName name;
        name.set_locality(sao_paulo);

        REQUIRE(name.get_entry_value(NID_localityName, nullptr, 0) == static_cast<int>(sao_paulo.size()));

        char buffer[64];
        REQUIRE(name.get_entry_value(NID_localityName, buffer, sizeof(buffer)) == static_cast<int>(sao_paulo.size()));
        REQUIRE(std::string(buffer) == sao_paulo);

        // A short buffer receives a truncated, NUL-terminated copy
        char small[4];
        REQUIRE(name.get_entry_value(NID_localityName, small, sizeof(small)) == 3);
        REQUIRE(std::string(small) == sao_paulo.substr(0, 3));
    }

    SECTION("Invalid UTF-8 is rejected") {
        CertificateName name;
        REQUIRE_THROWS_AS(name.set_locality("S\xC3 Paulo"), std::runtime_error);
        REQUIRE_THROWS_AS(name.add_entry_by_txt("L", "S\xC3 Paulo"), std::runtime_error);
        REQUIRE(name.entry_count() == 0);
    }
}

TEST_CASE_METHOD(CertificateNameTestFixture, "CertificateName string representation", "[CertificateName][string]") {
    auto name = createTestName();

    SECTION("to_string method") {
        std::string str = name.to_string();
        REQUIRE_FALSE(str.empty());
        REQUIRE(str.find("Test User") != std::string::npos);
    }

    SECTION("Legacy one_line method") {
        std::string str = name.one_line();
        REQUIRE_FALSE(str.empty());
        REQUIRE(str == name.to_string());
    }

    SECTION("Empty name string representation") {
        CertificateName empty;
        REQUIRE(empty.to_string().empty());
    }
}

TEST_CASE_METHOD(CertificateNameTestFixture, "CertificateName BIO operations", "[CertificateName][bio]") {
    auto name = createTestName();

    SECTION("Print to BIO") {
        auto bio = BioWrapper(BIO_new(BIO_s_mem()));
        REQUIRE(bio != nullptr);

        REQUIRE(name.print_ex(bio.get()));

        char* data;
        long length = BIO_get_mem_data(bio.get(), &data);
        REQUIRE(length > 0);

        std::string output(data, length);
        REQUIRE(output.find("Test User") != std::string::npos);
    }

    SECTION("Legacy one_line_print method") {
        auto bio = BioWrapper(BIO_new(BIO_s_mem()));
        REQUIRE(bio != nullptr);
        REQUIRE(name.one_line_print(bio.get(), 4)); // With indent
    }

    SECTION("Print with null BIO fails") {
        REQUIRE_FALSE(name.print_ex(nullptr));
    }

    SECTION("Print to FILE stream") {
        std::unique_ptr<FILE, int (*)(FILE*)> stream(std::tmpfile(), &std::fclose);
        REQUIRE(stream != nullptr);

        REQUIRE(name.print(stream.get()));
        // The BIO uses BIO_NOCLOSE, so the stream stays open and holds the output.
        REQUIRE(std::fflush(stream.get()) == 0);
        std::rewind(stream.get());
        std::string output;
        for (int c = std::fgetc(stream.get()); c != EOF; c = std::fgetc(stream.get())) {
            output.push_back(static_cast<char>(c));
        }
        REQUIRE(output.find("Test User") != std::string::npos);
    }
}

TEST_CASE_METHOD(CertificateNameTestFixture, "CertificateName comparison operators", "[CertificateName][comparison]") {
    auto name1 = createTestName();
    auto name2 = createTestName();
    auto different_name = createMinimalName();

    SECTION("Equality comparison") {
        REQUIRE(name1 == name2);
        REQUIRE_FALSE(name1 == different_name);
        REQUIRE_FALSE(name1 != name2);
        REQUIRE(name1 != different_name);
    }

    SECTION("Less than comparison") {
        // This depends on OpenSSL's X509_NAME_cmp implementation
        // We just verify the operation doesn't crash and is consistent
        bool less1 = name1 < different_name;
        bool less2 = different_name < name1;
        bool both_are_less = less1 && less2;

        // At least one should be false (they can't both be less than each other)
        REQUIRE_FALSE(both_are_less);
    }

    SECTION("Empty name comparisons") {
        CertificateName empty1, empty2;

        REQUIRE(empty1 == empty2);
        REQUIRE_FALSE(empty1 != empty2);
        REQUIRE_FALSE(empty1 < empty2);

        REQUIRE_FALSE(empty1 == name1);
        REQUIRE(empty1 != name1);
        REQUIRE(empty1 < name1);
        REQUIRE_FALSE(name1 < empty1);
    }
}

TEST_CASE_METHOD(CertificateNameTestFixture, "CertificateName hash functionality", "[CertificateName][hash]") {
    auto name1 = createTestName();
    auto name2 = createTestName();
    auto different_name = createMinimalName();

    SECTION("CertificateNameHash") {
        CertificateNameHash hasher;

        auto hash1 = hasher(name1);
        auto hash2 = hasher(name2);
        auto hash_diff = hasher(different_name);

        REQUIRE(hash1 == hash2); // Same content should have same hash
        REQUIRE(hash1 != hash_diff); // Different content should have different hash
    }

    SECTION("std::hash specialization") {
        std::hash<CertificateName> hasher;

        auto hash1 = hasher(name1);
        auto hash2 = hasher(name2);

        REQUIRE(hash1 == hash2);
    }

    SECTION("Hash of empty name") {
        CertificateNameHash hasher;
        CertificateName empty_name;

        REQUIRE(hasher(empty_name) != 0);
    }

    SECTION("Use in unordered containers") {
        std::unordered_set<CertificateName> name_set;
        name_set.insert(name1);
        name_set.insert(name2); // Should not increase size (same content)
        name_set.insert(different_name);

        REQUIRE(name_set.size() == 2);
        REQUIRE(name_set.count(name1) == 1);
        REQUIRE(name_set.count(different_name) == 1);

        std::unordered_map<CertificateName, std::string> name_map;
        name_map[name1] = "first";
        name_map[different_name] = "second";

        REQUIRE(name_map.size() == 2);
        REQUIRE(name_map[name2] == "first"); // Same content as name1
    }

    SECTION("Names that compare equal have equal hashes") {
        // X509_NAME_cmp compares the canonical encoding, which folds case and
        // collapses whitespace, so these names are equal.
        CertificateName lower;
        CertificateName upper;
        CertificateName spaced;
        REQUIRE_NOTHROW(lower.set_common_name("example"));
        REQUIRE_NOTHROW(upper.set_common_name("Example"));
        REQUIRE_NOTHROW(spaced.set_common_name("  example "));
        REQUIRE(lower == upper);
        REQUIRE(lower == spaced);

        CertificateNameHash hasher;
        REQUIRE(hasher(lower) == hasher(upper));
        REQUIRE(hasher(lower) == hasher(spaced));
        REQUIRE(std::hash<CertificateName>{}(lower) == std::hash<CertificateName>{}(upper));

        std::unordered_set<CertificateName> name_set{upper};
        REQUIRE(name_set.count(lower) == 1);
        REQUIRE(name_set.count(spaced) == 1);
        name_set.insert(lower);
        name_set.insert(spaced);
        REQUIRE(name_set.size() == 1);
    }

    SECTION("Hash of a moved-from name") {
        CertificateName null_name;
        CertificateName other(std::move(null_name));
        REQUIRE(CertificateNameHash{}(null_name) == 0);
    }
}

TEST_CASE_METHOD(CertificateNameTestFixture, "CertificateName to_string does not truncate", "[CertificateName][string]") {
    CertificateName name;
    const std::string long_value(60, 'a');
    for (int i = 0; i < 12; ++i) {
        REQUIRE_NOTHROW(name.set_organizational_unit(long_value + std::to_string(i)));
    }
    const std::string str = name.to_string();
    REQUIRE(str.size() > 512);
    REQUIRE(str.find(long_value + "11") != std::string::npos);
}

TEST_CASE_METHOD(CertificateNameTestFixture, "CertificateName error handling", "[CertificateName][errors]") {
    SECTION("Operations on empty name") {
        CertificateName empty_name;

        REQUIRE(empty_name.entry_count() == 0);
        REQUIRE(empty_name.find_entry_by_nid(NID_commonName) == -1);
        REQUIRE(empty_name.get_entry(0) == nullptr);
        REQUIRE(empty_name.get_entry_value(NID_commonName).empty());
        REQUIRE(empty_name.get_entry_value(NID_commonName, nullptr, 0) == -1);
        REQUIRE(empty_name.to_string().empty());
        auto mem_bio = BioWrapper(BIO_new(BIO_s_mem()));
        REQUIRE(empty_name.print_ex(mem_bio.get()));
    }

    SECTION("Invalid entry operations") {
        auto name = createTestName();

        // Invalid index
        REQUIRE(name.get_entry(-1) == nullptr);
        REQUIRE(name.get_entry(1000) == nullptr);

        // Non-existent NID
        REQUIRE(name.get_entry_value(NID_serialNumber).empty());
    }

    SECTION("Buffer operations with invalid parameters") {
        auto name = createTestName();

        // Null buffer
        REQUIRE(name.get_entry_value(NID_commonName, nullptr, 100) == 9);

        // Zero buffer size
        char buffer[1];
        int result = name.get_entry_value(NID_commonName, buffer, 0);
        REQUIRE(result <= 0);
    }
}

TEST_CASE_METHOD(CertificateNameTestFixture, "CertificateName edge cases", "[CertificateName][edge]") {
    SECTION("Empty string values") {
        CertificateName name;

        REQUIRE_THROWS_AS(name.set_common_name(""), std::invalid_argument);
        REQUIRE(name.common_name().empty());
        REQUIRE(name.entry_count() == 0);
    }

    SECTION("Unicode/special characters") {
        CertificateName name;

        // Test with some special characters (results may vary based on OpenSSL config)
        std::string special_name = "Test-User_123";
        REQUIRE_NOTHROW(name.set_common_name(special_name));
        REQUIRE(name.common_name() == special_name);
    }

    SECTION("Multiple entries with same NID") {
        CertificateName name;

        // Some fields can have multiple entries
        REQUIRE_NOTHROW(name.add_entry_by_nid(NID_organizationalUnitName, "Unit1"));
        REQUIRE_NOTHROW(name.add_entry_by_nid(NID_organizationalUnitName, "Unit2"));

        REQUIRE(name.entry_count() == 2);

        // find_entry should find the first one
        int index = name.find_entry_by_nid(NID_organizationalUnitName);
        REQUIRE(index >= 0);

        // Find the second one starting after the first
        int index2 = name.find_entry_by_nid(NID_organizationalUnitName, index);
        REQUIRE(index2 > index);
    }

    SECTION("Very long field values") {
        CertificateName name;

        std::string long_value(500, 'A'); // 500 character string
        REQUIRE_THROWS_AS(name.set_common_name(long_value), std::runtime_error);
        REQUIRE_FALSE(name.common_name() == long_value);
    }
}
TEST_CASE("CertificateName setters throw on a null handle", "[CertificateName][null]") {
    auto require_setters_throw = [](CertificateName& name) {
        REQUIRE_THROWS_AS(name.add_entry_by_nid(NID_commonName, "Test"), std::logic_error);
        REQUIRE_THROWS_AS(name.add_entry_by_txt("CN", "Test"), std::logic_error);
        REQUIRE_THROWS_AS(name.set_common_name("Test"), std::logic_error);

        // Queries that are defined for a null handle keep their answers.
        REQUIRE(name.entry_count() == 0);
        REQUIRE(name.to_string().empty());
        auto bio = BioWrapper(BIO_new(BIO_s_mem()));
        REQUIRE(bio);
        REQUIRE_FALSE(name.print_ex(bio.get()));
    };

    SECTION("Moved-from name") {
        CertificateName name;
        CertificateName other(std::move(name));
        require_setters_throw(name);
    }
}
