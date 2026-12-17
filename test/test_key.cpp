#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "sslpkix/x509/key.h"
#include "sslpkix/x509/key_factory.h"

#include <openssl/pem.h>
#include <openssl/evp.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <filesystem>
#include <fstream>
#include <memory> // For std::unique_ptr
#include <random>
#include <sstream>
#include <vector>

using namespace sslpkix;

struct KeyTestFixture {
    KeyTestFixture() = default;
    ~KeyTestFixture() = default;

    KeyTestFixture(const KeyTestFixture&) = delete;
    KeyTestFixture& operator=(const KeyTestFixture&) = delete;
    KeyTestFixture(KeyTestFixture&&) = delete;
    KeyTestFixture& operator=(KeyTestFixture&&) = delete;

    // Helper to create test PEM data
    std::string create_test_private_key_pem() {
        auto keypair = factory::generate_key_rsa(512);
        PrivateKey private_key(keypair, ResourceOwnership::Transfer);

        MemorySink memory_sink;
        REQUIRE_NOTHROW(memory_sink.open_rw());
        private_key.save(memory_sink);
        return memory_sink.read_all();
    }
};

// Test Key class basic functionality
TEST_CASE_METHOD(KeyTestFixture, "Key default constructor", "[Key][constructor]") {
    Key key;
    REQUIRE(key.has_handle());
    REQUIRE(key.handle() != nullptr);
    REQUIRE(key.algorithm() == KeyType::UNKNOWN);
}

TEST_CASE_METHOD(KeyTestFixture, "Key create method", "[Key][create]") {
    Key key;
    REQUIRE(key.has_handle());
    REQUIRE(key.handle() != nullptr);
    REQUIRE(key.algorithm() == KeyType::UNKNOWN); // Key is not generated yet
}

TEST_CASE_METHOD(KeyTestFixture, "Key move constructor", "[Key][move]") {
    Key original;
    EVP_PKEY* original_handle = original.handle();

    Key moved(std::move(original));
    REQUIRE(moved.has_handle());
    REQUIRE(moved.handle() == original_handle);
    // Original should be invalid after move (shared_ptr was moved)
    REQUIRE_FALSE(original.has_handle());
    REQUIRE(original.handle() == nullptr);
}

TEST_CASE_METHOD(KeyTestFixture, "Key assignment operators", "[Key][assignment]") {
    Key key1, key2;

    key2 = std::move(key1); // Move assignment
    REQUIRE(key1.handle() == nullptr);
    REQUIRE_FALSE(key1.has_handle());
    REQUIRE(key2.handle() != nullptr);
    REQUIRE(key2.has_handle());
    REQUIRE(key2 != key1);
}

TEST_CASE_METHOD(KeyTestFixture, "Key assignment", "[Key][assignment]") {
    auto keypair = factory::generate_key_rsa(512);
    REQUIRE(keypair != nullptr);

    PrivateKey private_key(keypair, ResourceOwnership::Transfer);
    Key new_key;

    REQUIRE_NOTHROW(new_key.assign(keypair, ResourceOwnership::Default)); // Already owned by private_key above
    REQUIRE(new_key.algorithm() == KeyType::RSA);
    REQUIRE(new_key == private_key);
    REQUIRE(new_key.has_public_key());
    REQUIRE(new_key.has_private_key());
}

#ifndef OPENSSL_NO_RSA
TEST_CASE_METHOD(KeyTestFixture, "Key RSA operations", "[Key][RSA]") {
    auto keypair = factory::generate_key_rsa(512);
    REQUIRE(keypair != nullptr);

    PrivateKey private_key(keypair, ResourceOwnership::Transfer);
    auto pubkey_only = private_key.pubkey();
    Key *public_key = pubkey_only.get();

    SECTION("Assign RSA keypair") {
        Key new_key;
        REQUIRE_NOTHROW(new_key.assign(keypair, ResourceOwnership::Default)); // Already owned by private_key above
        REQUIRE(new_key.algorithm() == KeyType::RSA);
        REQUIRE(new_key == *public_key);
        REQUIRE(new_key == private_key);
        REQUIRE(new_key.has_public_key());
        REQUIRE(new_key.has_private_key());
    }

    SECTION("Copy RSA keypair") {
        Key new_key;
        REQUIRE_NOTHROW(new_key.copy(keypair));
        REQUIRE(new_key.algorithm() == KeyType::RSA);
        REQUIRE(new_key == *public_key);
        REQUIRE(new_key == private_key);
        REQUIRE(new_key.has_public_key());
        REQUIRE(new_key.has_private_key());
    }

    SECTION("Assign RSA public key") {
        Key new_key;
        REQUIRE_NOTHROW(new_key.assign(public_key->handle(), ResourceOwnership::Default)); // Already owned by pubkey_only above
        REQUIRE(new_key.algorithm() == KeyType::RSA);
        REQUIRE(new_key == *public_key);
        REQUIRE(new_key == private_key);
        REQUIRE(new_key.has_public_key());
        REQUIRE_FALSE(new_key.has_private_key());
    }

    SECTION("Copy RSA public key") {
        Key new_key;
        REQUIRE_NOTHROW(new_key.copy(public_key->handle()));
        REQUIRE(new_key.algorithm() == KeyType::RSA);
        REQUIRE(new_key == *public_key);
        REQUIRE(new_key == private_key);
        REQUIRE(new_key.has_public_key());
        REQUIRE_FALSE(new_key.has_private_key());
    }
}
#endif

#ifndef OPENSSL_NO_DSA
TEST_CASE_METHOD(KeyTestFixture, "Key DSA operations", "[Key][DSA]") {
    auto keypair = factory::generate_key_dsa(2048, 256);
    REQUIRE(keypair != nullptr);

    PrivateKey key;
    REQUIRE_NOTHROW(key.assign(keypair, ResourceOwnership::Transfer));
    REQUIRE(key.algorithm() == KeyType::DSA);
    REQUIRE(key.has_public_key());
    REQUIRE(key.has_private_key());

    SECTION("Sign and verify with the generated key") {
        const unsigned char data[] = "sslpkix DSA test";
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> sctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        REQUIRE(sctx != nullptr);
        REQUIRE(EVP_DigestSignInit_ex(sctx.get(), nullptr, "SHA256", nullptr, nullptr, key.handle(), nullptr) == 1);
        size_t sig_len = 0;
        REQUIRE(EVP_DigestSign(sctx.get(), nullptr, &sig_len, data, sizeof(data)) == 1);
        std::vector<unsigned char> sig(sig_len);
        REQUIRE(EVP_DigestSign(sctx.get(), sig.data(), &sig_len, data, sizeof(data)) == 1);
        sig.resize(sig_len);

        auto pubkey = key.pubkey();
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> vctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        REQUIRE(vctx != nullptr);
        REQUIRE(EVP_DigestVerifyInit_ex(vctx.get(), nullptr, "SHA256", nullptr, nullptr, pubkey->handle(), nullptr) == 1);
        REQUIRE(EVP_DigestVerify(vctx.get(), sig.data(), sig.size(), data, sizeof(data)) == 1);
    }
}
#endif

#ifndef OPENSSL_NO_EC
TEST_CASE_METHOD(KeyTestFixture, "Key EC operations", "[Key][EC]") {
    auto keypair = factory::generate_key_ec(traits::EC::KeyGroup::P256);
    REQUIRE(keypair != nullptr);

    Key key;
    REQUIRE_NOTHROW(key.assign(keypair, ResourceOwnership::Transfer));
    REQUIRE(key.algorithm() == KeyType::EC);
}
#endif

TEST_CASE_METHOD(KeyTestFixture, "Key bit_length method", "[Key][bit_length]") {
    Key key;

    SECTION("Invalid key bit length") {
        REQUIRE(key.bit_length() == 0); // EVP_PKEY_bits returns 0 for null key
    }

    #ifndef OPENSSL_NO_RSA
    SECTION("RSA key bit length") {
        auto keypair = factory::generate_key_rsa(512);
        REQUIRE(keypair != nullptr);
        REQUIRE_NOTHROW(key.assign(keypair, ResourceOwnership::Transfer));
        REQUIRE(key.bit_length() == 512);
    }

    SECTION("RSA key generated with the default size is 2048 bits") {
        auto keypair = factory::generate_key_rsa();
        REQUIRE(keypair != nullptr);
        REQUIRE_NOTHROW(key.assign(keypair, ResourceOwnership::Transfer));
        REQUIRE(key.bit_length() == 2048);
    }
    #endif

    #ifndef OPENSSL_NO_DSA
    SECTION("DSA key bit length") {
        auto keypair = factory::generate_key_dsa(2048, 256);
        REQUIRE(keypair != nullptr);

        REQUIRE_NOTHROW(key.assign(keypair, ResourceOwnership::Transfer));
        REQUIRE(key.bit_length() == 2048);
    }
    #endif

    #ifndef OPENSSL_NO_EC
    SECTION("EC key bit length") {
        auto keypair = factory::generate_key_ec(traits::EC::KeyGroup::P256);
        REQUIRE(keypair != nullptr);
        REQUIRE_NOTHROW(key.assign(keypair, ResourceOwnership::Transfer));
        REQUIRE(key.bit_length() == 256);
    }
    #endif
}

TEST_CASE_METHOD(KeyTestFixture, "Key comparison operators", "[Key][comparison]") {
    Key key1, key2, key3;

    SECTION("Default keys comparison") {
        // Empty keys cannot be compared by OpenSSL, so they are reported as different
        REQUIRE_NOTHROW(key1 == key2);
        REQUIRE_FALSE(key1 == key2);
        REQUIRE(key1 != key2);
    }

    #ifndef OPENSSL_NO_EC
    SECTION("Keys of different types compare as different") {
        Key rsa_key(factory::generate_key_rsa(512), ResourceOwnership::Transfer);
        Key ec_key(factory::generate_key_ec(traits::EC::KeyGroup::P256), ResourceOwnership::Transfer);
        REQUIRE_NOTHROW(rsa_key == ec_key);
        REQUIRE_FALSE(rsa_key == ec_key);
        REQUIRE(rsa_key != ec_key);
        REQUIRE_FALSE(ec_key == rsa_key);
    }

    SECTION("Comparing keys of different types leaves no OpenSSL error queued") {
        Key rsa_key(factory::generate_key_rsa(512), ResourceOwnership::Transfer);
        Key ec_key(factory::generate_key_ec(traits::EC::KeyGroup::P256), ResourceOwnership::Transfer);
        ERR_clear_error();
        REQUIRE_FALSE(rsa_key == ec_key);
        REQUIRE(ERR_peek_error() == 0);
    }
    #endif

    SECTION("Different keys comparison") {
        // Copying a key should result in an equal key
        // So comparing the copied key with the original should not throw an error
        Key copied_key1(key1.handle(), ResourceOwnership::Default); // Already owned by key1 above
        REQUIRE(copied_key1 == key1);
        REQUIRE_FALSE(copied_key1 != key1);

        Key copied_key2(key2.handle(), ResourceOwnership::Default); // Already owned by key2 above
        REQUIRE(copied_key2 == key2);
        REQUIRE_FALSE(copied_key2 != key2);

        // Moving a key invalidates the original key
        // So comparing the new key with the original should return false
        Key new_key3(std::move(key1));
        REQUIRE(new_key3 != key1);
        REQUIRE_FALSE(new_key3 == key1);
        // While the new key is valid, the original key is invalid
        REQUIRE(new_key3.has_handle());
        REQUIRE_FALSE(key1.has_handle());
        // The new key should have a handle, the original key should not
        REQUIRE(new_key3.handle() != nullptr);
        REQUIRE(key1.handle() == nullptr);
    }
}

TEST_CASE_METHOD(KeyTestFixture, "Key external handle operations", "[Key][external]") {
    Key key;

    SECTION("Assign a null external handle") {
        EVP_PKEY* external_key = nullptr;

        Key new_key(external_key, ResourceOwnership::Transfer);
        REQUIRE(new_key.handle() == nullptr);
        REQUIRE(new_key.handle() == external_key);
    }

    SECTION("Assign a valid external handle") {
        EVP_PKEY* external_key = EVP_PKEY_new();
        REQUIRE(external_key != nullptr);

        Key new_key(external_key, ResourceOwnership::Transfer);
        REQUIRE(new_key.handle() != nullptr);
        REQUIRE(new_key.handle() == external_key);
    }
}

// Test PrivateKey class
TEST_CASE_METHOD(KeyTestFixture, "PrivateKey default constructor", "[PrivateKey][constructor]") {
    PrivateKey private_key;
    REQUIRE(private_key.has_handle());
    REQUIRE(private_key.handle() != nullptr);
}

TEST_CASE_METHOD(KeyTestFixture, "PrivateKey load from PEM", "[PrivateKey][load]") {
    std::string pem_data = create_test_private_key_pem();
    REQUIRE_FALSE(pem_data.empty());

    PrivateKey private_key;
    MemorySink sink;

    REQUIRE_NOTHROW(sink.open_ro(pem_data.c_str(), pem_data.length()));
    REQUIRE_NOTHROW(private_key.load(sink));
    REQUIRE(private_key.algorithm() == KeyType::RSA);
}

TEST_CASE_METHOD(KeyTestFixture, "PrivateKey save to PEM", "[PrivateKey][save]") {
    // First create and load a private key
    std::string pem_data = create_test_private_key_pem();
    REQUIRE_FALSE(pem_data.empty());

    PrivateKey private_key;
    MemorySink load_sink;

    REQUIRE_NOTHROW(load_sink.open_ro(pem_data.c_str(), pem_data.length()));
    REQUIRE_NOTHROW(private_key.load(load_sink));
    REQUIRE(private_key.algorithm() == KeyType::RSA);

    // Now save it
    MemorySink save_sink;
    REQUIRE_NOTHROW(save_sink.open_rw());
    REQUIRE_NOTHROW(private_key.save(save_sink));

    // Test that the saved key is the same as the loaded key
    REQUIRE(save_sink.read_all() == pem_data);
}

#ifndef OPENSSL_NO_RSA
TEST_CASE_METHOD(KeyTestFixture, "PrivateKey constructor for external handle", "[PrivateKey][contructor_for_external_handle]") {
    auto keypair = factory::generate_key_rsa(512);
    REQUIRE(keypair != nullptr);

    PrivateKey private_key(keypair, ResourceOwnership::Transfer);
    REQUIRE(private_key.handle() != nullptr);
    REQUIRE(private_key.has_handle());
    REQUIRE(private_key.algorithm() == KeyType::RSA);
}
#endif

// Test factory functions
TEST_CASE_METHOD(KeyTestFixture, "Factory make_key", "[factory][make_key]") {
    auto key = factory::make_key();
    REQUIRE(key != nullptr);
    REQUIRE(key->has_handle());
}

TEST_CASE_METHOD(KeyTestFixture, "Factory make_private_key", "[factory][make_private_key]") {
    auto private_key = factory::make_private_key();
    REQUIRE(private_key != nullptr);
    REQUIRE(private_key->has_handle());
}

// Test error conditions
TEST_CASE_METHOD(KeyTestFixture, "Key error conditions", "[Key][error]") {
    Key key;

    SECTION("Operations on default constructed key") {
        REQUIRE(key.has_handle());
        REQUIRE(key.algorithm() == KeyType::UNKNOWN);
    }

    SECTION("Assign null key") {
        REQUIRE_THROWS_AS(key.assign(nullptr, ResourceOwnership::Transfer), error::key::InvalidArgumentError);
    }

    SECTION("Copy null key") {
        REQUIRE_THROWS_AS(key.copy(nullptr), error::key::InvalidArgumentError);
    }
}

TEST_CASE_METHOD(KeyTestFixture, "PrivateKey error conditions", "[PrivateKey][error]") {
    PrivateKey private_key;

    SECTION("Save default constructed key") {
        std::string empty_pem;
        MemorySink sink;
        // This should throw a std::logic_error because the buffer is empty
        REQUIRE_THROWS_AS(sink.open_ro(empty_pem.c_str(), empty_pem.length()), std::invalid_argument);
        REQUIRE_THROWS_AS(private_key.save(sink), std::runtime_error);
    }

    SECTION("Load invalid PEM") {
        std::string invalid_pem = "invalid pem data";
        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_ro(invalid_pem.c_str(), invalid_pem.length()));
        REQUIRE_THROWS_AS(private_key.load(sink), error::key::RuntimeError);
    }
}

TEST_CASE_METHOD(KeyTestFixture, "Key pubkey", "[Key][pubkey]") {
    auto keypair = sslpkix::factory::generate_key_rsa(512);
    auto private_key = std::make_unique<sslpkix::PrivateKey>(keypair, ResourceOwnership::Transfer);
    // Create a public key from the private key
    auto public_key = std::make_unique<sslpkix::Key>(private_key->handle(), ResourceOwnership::Default); // Already owned by private_key above
    // Extract the public key from the private key
    auto extracted_public_key = private_key->pubkey();

    // Print the public keys to memory sinks
    MemorySink sink1, sink2;
    sink1.open_rw();
    sink2.open_rw();

    // Print the public keys to the memory sinks
    public_key->print_ex(sink1.handle());
    extracted_public_key->print_ex(sink2.handle());

    // Compare the printed public keys
    REQUIRE(sink1.read_all() == sink2.read_all());
}

TEST_CASE_METHOD(KeyTestFixture, "Key save and load public key", "[Key][save][load]") {
    auto keypair = factory::generate_key_rsa(512);
    PrivateKey private_key(keypair, ResourceOwnership::Transfer);
    auto public_key = private_key.pubkey();
    REQUIRE(public_key != nullptr);

    SECTION("Round-trip through a memory sink") {
        MemorySink save_sink;
        REQUIRE_NOTHROW(save_sink.open_rw());
        REQUIRE_NOTHROW(public_key->save(save_sink));

        const std::string pem = save_sink.read_all();
        REQUIRE_THAT(pem, Catch::Matchers::StartsWith("-----BEGIN PUBLIC KEY-----"));

        MemorySink load_sink;
        REQUIRE_NOTHROW(load_sink.open_ro(pem.c_str(), static_cast<int>(pem.length())));
        Key loaded;
        REQUIRE_NOTHROW(loaded.load(load_sink, nullptr));
        REQUIRE(loaded.algorithm() == KeyType::RSA);
        REQUIRE(loaded == *public_key);
        REQUIRE(loaded == private_key);
    }

    SECTION("Load invalid PEM throws and keeps the existing key") {
        const std::string invalid_pem = "invalid pem data";
        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_ro(invalid_pem.c_str(), static_cast<int>(invalid_pem.length())));
        REQUIRE_THROWS_AS(public_key->load(sink, nullptr), error::key::RuntimeError);
        REQUIRE(*public_key == private_key);
    }

    SECTION("Save a key with a null handle throws") {
        Key null_key(nullptr, ResourceOwnership::Default);
        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_rw());
        REQUIRE_THROWS_AS(null_key.save(sink), error::key::LogicError);
    }

    SECTION("Save an empty key throws") {
        Key empty_key;
        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_rw());
        REQUIRE_THROWS_AS(empty_key.save(sink), error::key::RuntimeError);
    }
}

TEST_CASE_METHOD(KeyTestFixture, "PrivateKey from_memory", "[PrivateKey][from_memory]") {
    SECTION("Loads a valid PEM") {
        const std::string pem = create_test_private_key_pem();
        auto key = PrivateKey::from_memory(pem);
        REQUIRE(key != nullptr);
        REQUIRE(key->algorithm() == KeyType::RSA);
        REQUIRE(detail::has_private_key(key->handle()));

        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_rw());
        REQUIRE_NOTHROW(key->save(sink));
        REQUIRE(sink.read_all() == pem);
    }

    SECTION("Loads an encrypted PEM with its password") {
        auto keypair = factory::generate_key_rsa(512);
        PrivateKey original(keypair, ResourceOwnership::Transfer);

        char password[] = "secret";
        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_rw());
        REQUIRE(PEM_write_bio_PrivateKey(sink.handle(), original.handle(), EVP_aes_256_cbc(),
                                         nullptr, 0, nullptr, password) == 1);
        const std::string encrypted_pem = sink.read_all();

        auto key = PrivateKey::from_memory(encrypted_pem, password);
        REQUIRE(key != nullptr);
        REQUIRE(*key == original);
    }

    SECTION("Throws on invalid PEM") {
        REQUIRE_THROWS_AS(PrivateKey::from_memory("invalid pem data"), error::key::RuntimeError);
    }

    SECTION("Throws on empty input") {
        REQUIRE_THROWS_AS(PrivateKey::from_memory(""), error::iosink::InvalidArgumentError);
    }
}

TEST_CASE_METHOD(KeyTestFixture, "PrivateKey from_file", "[PrivateKey][from_file]") {
    namespace fs = std::filesystem;

    SECTION("Loads a valid PEM file") {
        const std::string pem = create_test_private_key_pem();
        const fs::path path = fs::temp_directory_path()
            / ("sslpkix_test_key_" + std::to_string(std::random_device{}()) + ".pem");
        {
            std::ofstream out(path, std::ios::binary);
            REQUIRE(out.good());
            out << pem;
        }

        std::unique_ptr<PrivateKey> key;
        REQUIRE_NOTHROW(key = PrivateKey::from_file(path.string()));
        fs::remove(path);

        REQUIRE(key != nullptr);
        REQUIRE(key->algorithm() == KeyType::RSA);

        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_rw());
        REQUIRE_NOTHROW(key->save(sink));
        REQUIRE(sink.read_all() == pem);
    }

    SECTION("Throws on a missing file") {
        const fs::path path = fs::temp_directory_path() / "sslpkix_test_key_does_not_exist.pem";
        REQUIRE_FALSE(fs::exists(path));
        REQUIRE_THROWS_AS(PrivateKey::from_file(path.string()), error::iosink::RuntimeError);
    }
}

TEST_CASE("lookup_key_traits", "[traits][lookup]") {
    using namespace sslpkix::traits;

    SECTION("returns the matching traits for supported key type names") {
        auto rsa = lookup_key_traits("RSA");
        REQUIRE(rsa.has_value());
        REQUIRE(std::holds_alternative<key_type_traits<sslpkix::traits::RSA>>(*rsa));

        auto ed448 = lookup_key_traits("ED448");
        REQUIRE(ed448.has_value());
        REQUIRE(std::holds_alternative<key_type_traits<sslpkix::traits::ED>>(*ed448));

        auto x448 = lookup_key_traits("X448");
        REQUIRE(x448.has_value());
        REQUIRE(std::holds_alternative<key_type_traits<sslpkix::traits::X448>>(*x448));
    }

    SECTION("returns nullopt for null or unknown key type names") {
        REQUIRE_FALSE(lookup_key_traits(nullptr).has_value());
        REQUIRE_FALSE(lookup_key_traits("").has_value());
        REQUIRE_FALSE(lookup_key_traits("rsa").has_value()); // Names are case-sensitive
        REQUIRE_FALSE(lookup_key_traits("NOT-A-KEY-TYPE").has_value());
    }
}

TEST_CASE("dispatch_key_traits", "[traits][dispatch]") {
    using namespace sslpkix::traits;

    SECTION("invokes the visitor with the matching traits") {
        auto evp_type = dispatch_key_traits("X25519", [](const auto& key_traits) {
            return std::decay_t<decltype(key_traits)>::evp_pkey_type;
        });
        REQUIRE(evp_type == EVP_PKEY_X25519);
    }

    SECTION("throws on null or unknown key type names") {
        auto visitor = [](const auto&) { return 0; };
        REQUIRE_THROWS_AS(dispatch_key_traits(nullptr, visitor), sslpkix::error::key::InvalidArgumentError);
        REQUIRE_THROWS_AS(dispatch_key_traits("NOT-A-KEY-TYPE", visitor), sslpkix::error::key::InvalidArgumentError);
    }
}

TEST_CASE_METHOD(KeyTestFixture, "Key pubkey for non-RSA key types", "[Key][pubkey]") {
    EVP_PKEY* keypair = nullptr;

    SECTION("EC") { keypair = factory::generate_key_ec(traits::EC::KeyGroup::P256); }
    SECTION("ED25519") { keypair = factory::generate_key_ed(traits::ED::KeyGroup::ED25519); }
    SECTION("ED448") { keypair = factory::generate_key_ed(traits::ED::KeyGroup::ED448); }
    SECTION("X25519") { keypair = factory::generate_key<traits::X25519>(); }
    SECTION("X448") { keypair = factory::generate_key<traits::X448>(); }

    REQUIRE(keypair != nullptr);
    PrivateKey private_key(keypair, ResourceOwnership::Transfer);

    auto extracted_public_key = private_key.pubkey();
    REQUIRE(extracted_public_key != nullptr);
    REQUIRE(EVP_PKEY_eq(private_key.handle(), extracted_public_key->handle()) == 1);
}

TEST_CASE("Key accessors throw on a null handle", "[Key][null]") {
    auto require_accessors_throw = [](const Key& key) {
        REQUIRE_THROWS_AS(key.bit_length(), std::logic_error);
        REQUIRE_THROWS_AS(key.type_name(), std::logic_error);
        REQUIRE_THROWS_AS(key.base_type(), std::logic_error);
        REQUIRE_THROWS_AS(key.can_sign(), std::logic_error);
        auto bio = BioWrapper(BIO_new(BIO_s_mem()));
        REQUIRE(bio);
        REQUIRE_THROWS_AS(key.print_ex(bio.get()), std::logic_error);
        REQUIRE_THROWS_AS(key.print(), std::logic_error);

        // Queries that are defined for a null handle keep their answers.
        REQUIRE_FALSE(key.has_handle());
        REQUIRE_FALSE(key.has_public_key());
        REQUIRE_FALSE(key.has_private_key());
        REQUIRE(key.algorithm() == KeyType::UNKNOWN);
    };

    SECTION("Moved-from Key") {
        Key key;
        Key other(std::move(key));
        require_accessors_throw(key);
    }

    SECTION("Key constructed from a null handle") {
        Key key(nullptr, ResourceOwnership::Default);
        require_accessors_throw(key);
    }

    SECTION("Moved-from PrivateKey") {
        PrivateKey key(factory::generate_key_rsa(512), ResourceOwnership::Transfer);
        PrivateKey other(std::move(key));
        require_accessors_throw(key);
        REQUIRE(other.bit_length() == 512);
    }
}
