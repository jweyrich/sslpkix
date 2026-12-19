#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>

#include "sslpkix/x509/key.h"

#include <openssl/pem.h>
#include <openssl/evp.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <openssl/rsa.h>
#include <openssl/ui.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory> // For std::unique_ptr
#include <optional>
#include <random>
#include <string>
#include <type_traits>
#include <variant>
#include <vector>

using namespace sslpkix;

namespace {

// Returns the PEM encoding of a new 512-bit RSA private key.
std::string create_test_private_key_pem() {
    auto private_key = PrivateKey::generate_rsa(512);
    MemorySink sink;
    REQUIRE_NOTHROW(sink.open_rw());
    REQUIRE_NOTHROW(private_key.save_private(sink));
    return sink.read_all();
}

// Replaces OpenSSL's default UI method, for the lifetime of the object, with one that
// counts passphrase prompts and refuses them. OpenSSL's default PEM callback asks for a
// passphrase through this method, so a count of zero shows that nothing prompted.
class PromptRecorder {
public:
    PromptRecorder()
        : method_(UI_create_method("sslpkix test prompt recorder"), UI_destroy_method), previous_(UI_get_default_method()) {
        REQUIRE(method_);
        REQUIRE(UI_method_set_reader(method_.get(), &PromptRecorder::read) == 0);
        prompts_ = 0;
        UI_set_default_method(method_.get());
    }
    ~PromptRecorder() { UI_set_default_method(previous_); }
    PromptRecorder(const PromptRecorder&) = delete;
    PromptRecorder& operator=(const PromptRecorder&) = delete;

    int prompts() const { return prompts_; }

private:
    static int read(UI*, UI_STRING*) {
        ++prompts_;
        return -1;
    }

    static inline int prompts_ = 0;
    std::unique_ptr<UI_METHOD, decltype(&UI_destroy_method)> method_;
    const UI_METHOD* previous_;
};

// Returns the PEM encoding of `key`, encrypted with AES-256-CBC under `password`.
std::string encrypt_private_key_pem(const PrivateKey& key, const char* password) {
    MemorySink sink;
    REQUIRE_NOTHROW(sink.open_rw());
    REQUIRE(PEM_write_bio_PrivateKey(sink.handle(), key.handle(), EVP_aes_256_cbc(),
                                     nullptr, 0, nullptr, const_cast<char*>(password)) == 1);
    return sink.read_all();
}

// Returns the DER encoding of `key` as an EncryptedPrivateKeyInfo (PKCS#8), encrypted with
// AES-256-CBC under `password`.
std::vector<unsigned char> encrypt_private_key_der(const PrivateKey& key, const char* password) {
    MemorySink sink;
    REQUIRE_NOTHROW(sink.open_rw());
    REQUIRE(i2d_PKCS8PrivateKey_bio(sink.handle(), key.handle(), EVP_aes_256_cbc(), nullptr, 0,
                                    nullptr, const_cast<char*>(password)) == 1);
    const std::string der = sink.read_all();
    return std::vector<unsigned char>(der.begin(), der.end());
}

// Returns `key` encoded by `i2d`, through OpenSSL directly, to compare against the library.
std::vector<unsigned char> i2d_bytes(int (*i2d)(const EVP_PKEY*, unsigned char**), const PublicKey& key) {
    const int length = i2d(key.handle(), nullptr);
    REQUIRE(length > 0);
    std::vector<unsigned char> der(static_cast<size_t>(length));
    unsigned char* p = der.data();
    REQUIRE(i2d(key.handle(), &p) == length);
    return der;
}

std::string print_to_string(const std::function<int(BIO*)>& print) {
    MemorySink sink;
    REQUIRE_NOTHROW(sink.open_rw());
    REQUIRE(print(sink.handle()) == 1);
    return sink.read_all();
}

} // namespace

TEST_CASE("Keys have no empty state other than moved-from", "[Key][constructor]") {
    STATIC_REQUIRE_FALSE(std::is_default_constructible_v<PublicKey>);
    STATIC_REQUIRE_FALSE(std::is_default_constructible_v<PrivateKey>);
    STATIC_REQUIRE_FALSE(std::is_constructible_v<PublicKey, EVP_PKEY*>);
    STATIC_REQUIRE_FALSE(std::is_constructible_v<PrivateKey, EVP_PKEY*>);
    // A private key can be used as a public key, but not the other way around.
    STATIC_REQUIRE(std::is_convertible_v<PrivateKey, PublicKey>);
    STATIC_REQUIRE_FALSE(std::is_convertible_v<PublicKey, PrivateKey>);
}

TEST_CASE("PrivateKey generators", "[PrivateKey][generate]") {
#ifndef OPENSSL_NO_RSA
    SECTION("RSA") {
        auto key = PrivateKey::generate_rsa(512);
        REQUIRE(key.algorithm() == KeyType::RSA);
        REQUIRE(key.bit_length() == 512);
        REQUIRE(detail::has_private_key(key.handle()));
    }

    SECTION("RSA defaults to 2048 bits") {
        REQUIRE(PrivateKey::generate_rsa().bit_length() == 2048);
    }
#endif

#ifndef OPENSSL_NO_DSA
    SECTION("DSA") {
        auto key = PrivateKey::generate_dsa(2048, 256);
        REQUIRE(key.algorithm() == KeyType::DSA);
        REQUIRE(key.bit_length() == 2048);
        REQUIRE(detail::has_private_key(key.handle()));
    }
#endif

#ifndef OPENSSL_NO_DH
    SECTION("DH") {
        auto key = PrivateKey::generate_dh(traits::DH::KeyGroup::FFDHE_2048);
        REQUIRE(key.algorithm() == KeyType::DH);
        REQUIRE(detail::has_private_key(key.handle()));
    }
#endif

#ifndef OPENSSL_NO_EC
    SECTION("EC") {
        auto key = PrivateKey::generate_ec(traits::EC::KeyGroup::P256);
        REQUIRE(key.algorithm() == KeyType::EC);
        REQUIRE(key.bit_length() == 256);
        REQUIRE(detail::has_private_key(key.handle()));
    }
#endif

    SECTION("ED25519 and ED448") {
        REQUIRE(PrivateKey::generate_ed(traits::ED::KeyGroup::ED25519).algorithm() == KeyType::ED25519);
        REQUIRE(PrivateKey::generate_ed(traits::ED::KeyGroup::ED448).algorithm() == KeyType::ED448);
    }

    SECTION("X25519 and X448") {
        REQUIRE(PrivateKey::generate_x25519().algorithm() == KeyType::X25519);
        REQUIRE(PrivateKey::generate_x448().algorithm() == KeyType::X448);
    }

    SECTION("Generic generate<traits::T>") {
        REQUIRE(PrivateKey::generate<traits::X25519>().algorithm() == KeyType::X25519);
        REQUIRE(PrivateKey::generate<traits::ED25519>().algorithm() == KeyType::ED25519);
        REQUIRE(PrivateKey::generate<traits::ED448>().algorithm() == KeyType::ED448);
    }

    SECTION("generate_key_ex rejects a null key type") {
        REQUIRE_THROWS_AS(detail::generate_key_ex(nullptr), error::key::InvalidArgumentError);
    }
}

TEST_CASE("Copies share one EVP_PKEY", "[Key][copy]") {
    auto key = PrivateKey::generate_ec();

    SECTION("Copy construction") {
        PrivateKey copy(key);
        REQUIRE(copy.handle() == key.handle());
        REQUIRE(copy == key);
    }

    SECTION("Copy assignment") {
        auto other = PrivateKey::generate_ec();
        other = key;
        REQUIRE(other.handle() == key.handle());
    }

    SECTION("Self copy assignment") {
        EVP_PKEY* handle = key.handle();
        auto& self = key;
        key = self;
        REQUIRE(key.handle() == handle);
    }

    SECTION("A PublicKey copied from a PrivateKey shares its EVP_PKEY") {
        PublicKey public_view = key;
        REQUIRE(public_view.handle() == key.handle());
    }

    SECTION("A copy outlives the original") {
        std::optional<PrivateKey> original = PrivateKey::generate_rsa(512);
        PublicKey copy = *original;
        original.reset();
        REQUIRE(copy.bit_length() == 512);
    }

    SECTION("Copying a moved-from key gives a moved-from key") {
        PrivateKey moved_to(std::move(key));
        PrivateKey copy(key);
        REQUIRE_FALSE(copy.has_handle());
    }
}

TEST_CASE("Moves leave the source empty", "[Key][move]") {
    auto key = PrivateKey::generate_ec();
    EVP_PKEY* handle = key.handle();

    SECTION("Move construction") {
        PrivateKey moved(std::move(key));
        REQUIRE(moved.handle() == handle);
        REQUIRE_FALSE(key.has_handle());
        REQUIRE(key.handle() == nullptr);
    }

    SECTION("Move assignment") {
        auto other = PrivateKey::generate_ec();
        other = std::move(key);
        REQUIRE(other.handle() == handle);
        REQUIRE_FALSE(key.has_handle());
        REQUIRE(other != key);
    }

    SECTION("Self move assignment keeps the key") {
        auto& self = key;
        key = std::move(self);
        REQUIRE(key.handle() == handle);
    }
}

TEST_CASE("wrap borrows a handle by incrementing its reference count", "[Key][wrap]") {
    SECTION("PublicKey::wrap") {
        auto source = PrivateKey::generate_rsa(512).public_key();
        EVP_PKEY* raw = source.handle();
        REQUIRE(EVP_PKEY_up_ref(raw) == 1);

        auto key = PublicKey::wrap(raw);
        REQUIRE(key.handle() == raw);
        // Drop our references. The wrapped key holds its own, so it stays valid.
        EVP_PKEY_free(raw);
        { auto drop = std::move(source); }
        REQUIRE(key.bit_length() == 512);
    }

    SECTION("PrivateKey::wrap") {
        auto source = PrivateKey::generate_ec();
        EVP_PKEY* raw = source.handle();
        auto key = PrivateKey::wrap(raw);
        REQUIRE(key.handle() == raw);
        { auto drop = std::move(source); }
        REQUIRE(key.algorithm() == KeyType::EC);
    }

    SECTION("wrap rejects null") {
        REQUIRE_THROWS_AS(PublicKey::wrap(nullptr), error::key::InvalidArgumentError);
        REQUIRE_THROWS_AS(PrivateKey::wrap(nullptr), error::key::InvalidArgumentError);
    }

    SECTION("wrap rejects an EVP_PKEY with no key material") {
        detail::handle_ptr empty(EVP_PKEY_new());
        REQUIRE(empty);
        REQUIRE_THROWS_AS(PublicKey::wrap(empty.get()), error::key::InvalidArgumentError);
        REQUIRE_THROWS_AS(PrivateKey::wrap(empty.get()), error::key::InvalidArgumentError);
    }

    SECTION("PrivateKey::wrap rejects a key with no private part") {
        auto public_only = PrivateKey::generate_ec().public_key();
        REQUIRE_THROWS_AS(PrivateKey::wrap(public_only.handle()), error::key::InvalidArgumentError);
        REQUIRE_NOTHROW(PublicKey::wrap(public_only.handle()));
    }
}

#ifndef OPENSSL_NO_RSA
TEST_CASE("Presence checks do not validate the key", "[Key][presence]") {
    // An RSA key with an even modulus and d = 3 is malformed: OpenSSL's public and
    // private checks reject it. Its components are still there.
    std::unique_ptr<BIGNUM, decltype(&BN_free)> n(BN_new(), BN_free);
    std::unique_ptr<BIGNUM, decltype(&BN_free)> e(BN_new(), BN_free);
    std::unique_ptr<BIGNUM, decltype(&BN_free)> d(BN_new(), BN_free);
    REQUIRE((n && e && d));
    REQUIRE(BN_set_bit(n.get(), 511) == 1);
    REQUIRE(BN_set_bit(n.get(), 1) == 1);
    REQUIRE(BN_set_word(e.get(), RSA_F4) == 1);
    REQUIRE(BN_set_word(d.get(), 3) == 1);

    auto make_rsa = [&](int selection) {
        std::unique_ptr<OSSL_PARAM_BLD, decltype(&OSSL_PARAM_BLD_free)> bld(OSSL_PARAM_BLD_new(), OSSL_PARAM_BLD_free);
        REQUIRE(bld);
        REQUIRE(OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_N, n.get()) == 1);
        REQUIRE(OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_E, e.get()) == 1);
        if (selection == EVP_PKEY_KEYPAIR) {
            REQUIRE(OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_D, d.get()) == 1);
        }
        std::unique_ptr<OSSL_PARAM, decltype(&OSSL_PARAM_free)> params(OSSL_PARAM_BLD_to_param(bld.get()), OSSL_PARAM_free);
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
            EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr), EVP_PKEY_CTX_free);
        REQUIRE((params && ctx));
        REQUIRE(EVP_PKEY_fromdata_init(ctx.get()) == 1);
        EVP_PKEY* raw = nullptr;
        REQUIRE(EVP_PKEY_fromdata(ctx.get(), &raw, selection, params.get()) == 1);
        return detail::handle_ptr(raw);
    };

    ERR_clear_error();

    SECTION("A malformed key pair has both parts") {
        auto key = make_rsa(EVP_PKEY_KEYPAIR);
        REQUIRE(detail::has_public_key(key.get()));
        REQUIRE(detail::has_private_key(key.get()));
        REQUIRE_NOTHROW(PrivateKey::wrap(key.get()));
    }

    SECTION("A malformed public key has only the public part") {
        auto key = make_rsa(EVP_PKEY_PUBLIC_KEY);
        REQUIRE(detail::has_public_key(key.get()));
        REQUIRE_FALSE(detail::has_private_key(key.get()));
        REQUIRE_NOTHROW(PublicKey::wrap(key.get()));
    }

    REQUIRE(ERR_peek_error() == 0);
}
#endif

TEST_CASE("Presence checks leave no OpenSSL error queued", "[Key][presence]") {
    ERR_clear_error();

    SECTION("A key with no private part") {
        auto key = PrivateKey::generate_ec().public_key();
        REQUIRE(detail::has_public_key(key.handle()));
        REQUIRE_FALSE(detail::has_private_key(key.handle()));
    }

    SECTION("An EVP_PKEY with no key material") {
        detail::handle_ptr empty(EVP_PKEY_new());
        REQUIRE(empty);
        REQUIRE_FALSE(detail::has_public_key(empty.get()));
        REQUIRE_FALSE(detail::has_private_key(empty.get()));
    }

    SECTION("A null key") {
        REQUIRE_FALSE(detail::has_public_key(nullptr));
        REQUIRE_FALSE(detail::has_private_key(nullptr));
    }

    REQUIRE(ERR_peek_error() == 0);
}

TEST_CASE("PrivateKey::public_key holds only the public part", "[PrivateKey][public_key]") {
    std::optional<PrivateKey> key;

#ifndef OPENSSL_NO_RSA
    SECTION("RSA") { key = PrivateKey::generate_rsa(512); }
#endif
#ifndef OPENSSL_NO_DSA
    SECTION("DSA") { key = PrivateKey::generate_dsa(2048, 256); }
#endif
#ifndef OPENSSL_NO_DH
    SECTION("DH") { key = PrivateKey::generate_dh(); }
#endif
#ifndef OPENSSL_NO_EC
    SECTION("EC") { key = PrivateKey::generate_ec(traits::EC::KeyGroup::P256); }
#endif
    SECTION("ED25519") { key = PrivateKey::generate_ed(traits::ED::KeyGroup::ED25519); }
    SECTION("ED448") { key = PrivateKey::generate_ed(traits::ED::KeyGroup::ED448); }
    SECTION("X25519") { key = PrivateKey::generate_x25519(); }
    SECTION("X448") { key = PrivateKey::generate_x448(); }

    REQUIRE(key.has_value());
    PublicKey public_key = key->public_key();
    REQUIRE(public_key.handle() != key->handle());
    REQUIRE(public_key == *key);
    REQUIRE(public_key.algorithm() == key->algorithm());
    REQUIRE(detail::has_public_key(public_key.handle()));
    REQUIRE_FALSE(detail::has_private_key(public_key.handle()));
}

#ifndef OPENSSL_NO_DSA
TEST_CASE("A DSA key signs, and its public key verifies", "[PrivateKey][DSA]") {
    auto key = PrivateKey::generate_dsa(2048, 256);

    const unsigned char data[] = "sslpkix DSA test";
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> sctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    REQUIRE(sctx != nullptr);
    REQUIRE(EVP_DigestSignInit_ex(sctx.get(), nullptr, "SHA256", nullptr, nullptr, key.handle(), nullptr) == 1);
    size_t sig_len = 0;
    REQUIRE(EVP_DigestSign(sctx.get(), nullptr, &sig_len, data, sizeof(data)) == 1);
    std::vector<unsigned char> sig(sig_len);
    REQUIRE(EVP_DigestSign(sctx.get(), sig.data(), &sig_len, data, sizeof(data)) == 1);
    sig.resize(sig_len);

    auto pubkey = key.public_key();
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> vctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    REQUIRE(vctx != nullptr);
    REQUIRE(EVP_DigestVerifyInit_ex(vctx.get(), nullptr, "SHA256", nullptr, nullptr, pubkey.handle(), nullptr) == 1);
    REQUIRE(EVP_DigestVerify(vctx.get(), sig.data(), sig.size(), data, sizeof(data)) == 1);
}
#endif

TEST_CASE("Key comparison", "[Key][comparison]") {
    auto rsa_key = PrivateKey::generate_rsa(512);

    SECTION("A key equals its public key and its copies") {
        REQUIRE(rsa_key == rsa_key.public_key());
        REQUIRE(rsa_key.public_key() == rsa_key);
        REQUIRE(PublicKey(rsa_key) == rsa_key);
    }

    SECTION("Different keys of the same type are different") {
        REQUIRE(rsa_key != PrivateKey::generate_rsa(512));
    }

#ifndef OPENSSL_NO_EC
    SECTION("Keys of different types compare as different") {
        auto ec_key = PrivateKey::generate_ec(traits::EC::KeyGroup::P256);
        REQUIRE_NOTHROW(rsa_key == ec_key);
        REQUIRE_FALSE(rsa_key == ec_key);
        REQUIRE(rsa_key != ec_key);
        REQUIRE_FALSE(ec_key == rsa_key);
    }

    SECTION("Comparing keys of different types leaves no OpenSSL error queued") {
        auto ec_key = PrivateKey::generate_ec(traits::EC::KeyGroup::P256);
        ERR_clear_error();
        REQUIRE_FALSE(rsa_key == ec_key);
        REQUIRE(ERR_peek_error() == 0);
    }
#endif

    SECTION("A moved-from key equals only another moved-from key") {
        auto a = PrivateKey::generate_ec();
        auto b = PrivateKey::generate_ec();
        PrivateKey a2(std::move(a));
        PrivateKey b2(std::move(b));
        REQUIRE(a == b);
        REQUIRE(a != a2);
        REQUIRE(a2 != a);
    }
}

TEST_CASE("Saving a key", "[Key][save]") {
    auto key = PrivateKey::generate_rsa(512);

    SECTION("save writes only the public part, also for a PrivateKey") {
        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_rw());
        REQUIRE_NOTHROW(key.save(sink));
        const std::string pem = sink.read_all();
        REQUIRE_THAT(pem, Catch::Matchers::StartsWith("-----BEGIN PUBLIC KEY-----"));
        REQUIRE(PublicKey::from_memory(pem) == key);
    }

    SECTION("save_private writes the private part") {
        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_rw());
        REQUIRE_NOTHROW(key.save_private(sink));
        const std::string pem = sink.read_all();
        REQUIRE_THAT(pem, Catch::Matchers::StartsWith("-----BEGIN PRIVATE KEY-----"));
        REQUIRE(PrivateKey::from_memory(pem) == key);
    }

    SECTION("Saving a moved-from key throws") {
        PrivateKey other(std::move(key));
        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_rw());
        REQUIRE_THROWS_AS(key.save(sink), error::key::LogicError);
        REQUIRE_THROWS_AS(key.save_private(sink), error::key::LogicError);
    }
}

TEST_CASE("PublicKey::from_der", "[PublicKey][load]") {
    auto key = PrivateKey::generate_ec();

    unsigned char* der = nullptr;
    const int length = i2d_PUBKEY(key.handle(), &der);
    REQUIRE(length > 0);
    std::unique_ptr<unsigned char, void (*)(unsigned char*)> der_guard(der, [](unsigned char* ptr) { OPENSSL_free(ptr); });

    auto decoded = PublicKey::from_der(der, length);
    REQUIRE(decoded == key);
    REQUIRE_FALSE(detail::has_private_key(decoded.handle()));

    REQUIRE_THROWS_AS(PublicKey::from_der(nullptr, length), error::key::InvalidArgumentError);
    REQUIRE_THROWS_AS(PublicKey::from_der(der, 0), error::key::InvalidArgumentError);
    const unsigned char garbage[] = {0x30, 0x03, 0x02, 0x01, 0x00};
    REQUIRE_THROWS_AS(PublicKey::from_der(garbage, sizeof(garbage)), error::key::RuntimeError);
}

TEST_CASE("Keys convert to PEM strings", "[Key][string]") {
    auto key = PrivateKey::generate_ec();

    SECTION("to_pem returns what save writes: the public part only") {
        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_rw());
        REQUIRE_NOTHROW(key.save(sink));

        const std::string pem = key.to_pem();
        REQUIRE(pem == sink.read_all());
        REQUIRE_THAT(pem, Catch::Matchers::StartsWith("-----BEGIN PUBLIC KEY-----"));
        REQUIRE(PublicKey::from_memory(pem) == key);
    }

    SECTION("to_pem_private returns what save_private writes") {
        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_rw());
        REQUIRE_NOTHROW(key.save_private(sink));

        const std::string pem = key.to_pem_private();
        REQUIRE(pem == sink.read_all());
        REQUIRE_THAT(pem, Catch::Matchers::StartsWith("-----BEGIN PRIVATE KEY-----"));
        auto decoded = PrivateKey::from_memory(pem);
        REQUIRE(decoded == key);
        REQUIRE(EVP_PKEY_eq(decoded.handle(), key.handle()) == 1);
    }

    SECTION("A moved-from key throws") {
        PrivateKey other(std::move(key));
        REQUIRE_THROWS_AS(key.to_pem(), error::key::LogicError);
        REQUIRE_THROWS_AS(key.to_pem_private(), error::key::LogicError);
    }
}

TEST_CASE("PublicKey DER encoding", "[PublicKey][der]") {
    auto key = PrivateKey::generate_ec();

    SECTION("to_der returns the SubjectPublicKeyInfo, also for a PrivateKey") {
        const std::vector<unsigned char> der = key.to_der();
        REQUIRE(der == i2d_bytes(i2d_PUBKEY, key));

        auto decoded = PublicKey::from_der(der);
        REQUIRE(decoded == key);
        REQUIRE_FALSE(detail::has_private_key(decoded.handle()));
    }

    SECTION("from_der rejects an empty vector") {
        REQUIRE_THROWS_AS(PublicKey::from_der(std::vector<unsigned char>()), error::key::InvalidArgumentError);
    }

    SECTION("from_der rejects bytes after the key") {
        std::vector<unsigned char> der = key.to_der();
        der.push_back(0x00);
        REQUIRE_THROWS_AS(PublicKey::from_der(der), error::key::RuntimeError);
        REQUIRE_THROWS_AS(PublicKey::from_der(der.data(), static_cast<long>(der.size())), error::key::RuntimeError);
    }

    SECTION("A moved-from key throws") {
        PrivateKey other(std::move(key));
        REQUIRE_THROWS_AS(key.to_der(), error::key::LogicError);
    }
}

TEST_CASE("PrivateKey DER encoding", "[PrivateKey][der]") {
    SECTION("to_der_private round-trips every key type through from_der") {
        std::vector<PrivateKey> keys;
        keys.push_back(PrivateKey::generate_rsa(512));
        keys.push_back(PrivateKey::generate_ec());
        keys.push_back(PrivateKey::generate_ed());
        keys.push_back(PrivateKey::generate_ed(traits::ED::KeyGroup::ED448));
        keys.push_back(PrivateKey::generate_x25519());
        keys.push_back(PrivateKey::generate_x448());

        for (const auto& key : keys) {
            CAPTURE(key.type_name());
            const std::vector<unsigned char> der = key.to_der_private();
            auto decoded = PrivateKey::from_der(der);
            REQUIRE(decoded.algorithm() == key.algorithm());
            REQUIRE(detail::has_private_key(decoded.handle()));
            REQUIRE(EVP_PKEY_eq(decoded.handle(), key.handle()) == 1);
            REQUIRE(decoded.to_der_private() == der);
        }
    }

    SECTION("to_der_private writes an unencrypted PKCS#8 PrivateKeyInfo") {
        auto key = PrivateKey::generate_rsa(512);
        const std::vector<unsigned char> der = key.to_der_private();

        const unsigned char* p = der.data();
        PKCS8_PRIV_KEY_INFO* info = d2i_PKCS8_PRIV_KEY_INFO(nullptr, &p, static_cast<long>(der.size()));
        REQUIRE(info != nullptr);
        PKCS8_PRIV_KEY_INFO_free(info);
        REQUIRE(p == der.data() + der.size());
    }

    SECTION("to_der_private and to_pem_private encode the same key") {
        auto key = PrivateKey::generate_ec();
        const std::vector<unsigned char> der = key.to_der_private();
        auto from_pem = PrivateKey::from_memory(key.to_pem_private());
        REQUIRE(from_pem.to_der_private() == der);
    }

    SECTION("from_der reads a traditional (algorithm-specific) private key") {
        auto key = PrivateKey::generate_rsa(512);
        const std::vector<unsigned char> der = i2d_bytes(i2d_PrivateKey, key); // RSAPrivateKey (PKCS#1)
        REQUIRE(der != key.to_der_private());

        auto decoded = PrivateKey::from_der(der);
        REQUIRE(EVP_PKEY_eq(decoded.handle(), key.handle()) == 1);
        REQUIRE(detail::has_private_key(decoded.handle()));
    }

    SECTION("from_der reads an encrypted PKCS#8 key with its password, and does not prompt") {
        auto key = PrivateKey::generate_ec();
        const std::vector<unsigned char> der = encrypt_private_key_der(key, "secret");

        PromptRecorder recorder;
        auto decoded = PrivateKey::from_der(der, "secret");
        REQUIRE(EVP_PKEY_eq(decoded.handle(), key.handle()) == 1);
        REQUIRE(recorder.prompts() == 0);
    }

    SECTION("from_der throws on an encrypted key without a password, and does not prompt") {
        const std::vector<unsigned char> der = encrypt_private_key_der(PrivateKey::generate_ec(), "secret");

        PromptRecorder recorder;
        REQUIRE_THROWS_AS(PrivateKey::from_der(der), error::key::RuntimeError);
        REQUIRE(recorder.prompts() == 0);
    }

    SECTION("from_der throws on an encrypted key with the wrong password") {
        const std::vector<unsigned char> der = encrypt_private_key_der(PrivateKey::generate_ec(), "secret");

        PromptRecorder recorder;
        REQUIRE_THROWS_AS(PrivateKey::from_der(der, "wrong"), error::key::RuntimeError);
        REQUIRE(recorder.prompts() == 0);
    }

    SECTION("from_der throws on a public key") {
        const std::vector<unsigned char> der = PrivateKey::generate_ec().to_der();
        REQUIRE_THROWS_AS(PrivateKey::from_der(der), error::key::RuntimeError);
    }

    SECTION("from_der rejects bytes after the key") {
        std::vector<unsigned char> der = PrivateKey::generate_ec().to_der_private();
        der.push_back(0x00);
        REQUIRE_THROWS_AS(PrivateKey::from_der(der), error::key::RuntimeError);
    }

    SECTION("from_der rejects empty and invalid input") {
        REQUIRE_THROWS_AS(PrivateKey::from_der(std::vector<unsigned char>()), error::key::InvalidArgumentError);
        REQUIRE_THROWS_AS(PrivateKey::from_der(nullptr, 10), error::key::InvalidArgumentError);
        const unsigned char garbage[] = {0x30, 0x03, 0x02, 0x01, 0x00};
        REQUIRE_THROWS_AS(PrivateKey::from_der(garbage, 0), error::key::InvalidArgumentError);
        REQUIRE_THROWS_AS(PrivateKey::from_der(garbage, sizeof(garbage)), error::key::RuntimeError);
    }

    SECTION("A moved-from key throws") {
        auto key = PrivateKey::generate_ec();
        PrivateKey other(std::move(key));
        REQUIRE_THROWS_AS(key.to_der_private(), error::key::LogicError);
    }
}

TEST_CASE("Printing a key", "[Key][print]") {
    auto key = PrivateKey::generate_rsa(512);

    const std::string public_text = print_to_string([&](BIO* bio) { return key.print_ex(bio); });
    const std::string private_text = print_to_string([&](BIO* bio) { return key.print_private_ex(bio); });

    // print_ex prints only the public part, also for a PrivateKey.
    REQUIRE_THAT(public_text, Catch::Matchers::ContainsSubstring("Public-Key"));
    REQUIRE_THAT(public_text, !Catch::Matchers::ContainsSubstring("privateExponent"));
    REQUIRE_THAT(private_text, Catch::Matchers::ContainsSubstring("privateExponent"));
}

TEST_CASE("PublicKey loading", "[PublicKey][load]") {
    auto private_key = PrivateKey::generate_rsa(512);
    MemorySink save_sink;
    REQUIRE_NOTHROW(save_sink.open_rw());
    REQUIRE_NOTHROW(private_key.save(save_sink));
    const std::string pem = save_sink.read_all();

    SECTION("from_pem") {
        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_ro(pem.c_str(), static_cast<int>(pem.length())));
        auto key = PublicKey::from_pem(sink);
        REQUIRE(key.algorithm() == KeyType::RSA);
        REQUIRE(key == private_key);
        REQUIRE_FALSE(detail::has_private_key(key.handle()));
    }

    SECTION("from_memory") {
        REQUIRE(PublicKey::from_memory(pem) == private_key);
    }

    SECTION("from_file") {
        namespace fs = std::filesystem;
        const fs::path path = fs::temp_directory_path() /
                              ("sslpkix_test_pubkey_" + std::to_string(std::random_device{}()) + ".pem");
        {
            std::ofstream out(path, std::ios::binary);
            REQUIRE(out.good());
            out << pem;
        }
        std::optional<PublicKey> key;
        REQUIRE_NOTHROW(key = PublicKey::from_file(path.string()));
        fs::remove(path);
        REQUIRE(*key == private_key);
    }

    SECTION("Invalid PEM throws") {
        REQUIRE_THROWS_AS(PublicKey::from_memory("invalid pem data"), error::key::RuntimeError);
    }

    SECTION("Empty input throws") {
        REQUIRE_THROWS_AS(PublicKey::from_memory(""), error::iosink::InvalidArgumentError);
    }
}

TEST_CASE("PrivateKey from_memory", "[PrivateKey][from_memory]") {
    SECTION("Loads a valid PEM") {
        const std::string pem = create_test_private_key_pem();
        auto key = PrivateKey::from_memory(pem);
        REQUIRE(key.algorithm() == KeyType::RSA);
        REQUIRE(detail::has_private_key(key.handle()));

        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_rw());
        REQUIRE_NOTHROW(key.save_private(sink));
        REQUIRE(sink.read_all() == pem);
    }

    SECTION("Loads an encrypted PEM with its password") {
        auto original = PrivateKey::generate_rsa(512);
        const std::string encrypted_pem = encrypt_private_key_pem(original, "secret");

        PromptRecorder recorder;
        auto key = PrivateKey::from_memory(encrypted_pem, "secret");
        REQUIRE(key == original);
        REQUIRE(recorder.prompts() == 0);
    }

    SECTION("Throws on an encrypted PEM without a password, and does not prompt") {
        const std::string encrypted_pem = encrypt_private_key_pem(PrivateKey::generate_rsa(512), "secret");

        PromptRecorder recorder;
        REQUIRE_THROWS_AS(PrivateKey::from_memory(encrypted_pem), error::key::RuntimeError);
        REQUIRE(recorder.prompts() == 0);
    }

    SECTION("Throws on an encrypted PEM with the wrong password") {
        const std::string encrypted_pem = encrypt_private_key_pem(PrivateKey::generate_rsa(512), "secret");

        PromptRecorder recorder;
        REQUIRE_THROWS_AS(PrivateKey::from_memory(encrypted_pem, "wrong"), error::key::RuntimeError);
        REQUIRE(recorder.prompts() == 0);
    }

    SECTION("Throws on a public key PEM") {
        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_rw());
        REQUIRE_NOTHROW(PrivateKey::generate_ec().save(sink));
        REQUIRE_THROWS_AS(PrivateKey::from_memory(sink.read_all()), error::key::RuntimeError);
    }

    SECTION("Throws on invalid PEM") {
        REQUIRE_THROWS_AS(PrivateKey::from_memory("invalid pem data"), error::key::RuntimeError);
    }

    SECTION("Throws on empty input") {
        REQUIRE_THROWS_AS(PrivateKey::from_memory(""), error::iosink::InvalidArgumentError);
    }
}

TEST_CASE("PrivateKey from_file", "[PrivateKey][from_file]") {
    namespace fs = std::filesystem;

    SECTION("Loads a valid PEM file") {
        const std::string pem = create_test_private_key_pem();
        const fs::path path = fs::temp_directory_path() /
                              ("sslpkix_test_key_" + std::to_string(std::random_device{}()) + ".pem");
        {
            std::ofstream out(path, std::ios::binary);
            REQUIRE(out.good());
            out << pem;
        }

        std::optional<PrivateKey> key;
        REQUIRE_NOTHROW(key = PrivateKey::from_file(path.string()));
        fs::remove(path);

        REQUIRE(key->algorithm() == KeyType::RSA);

        MemorySink sink;
        REQUIRE_NOTHROW(sink.open_rw());
        REQUIRE_NOTHROW(key->save_private(sink));
        REQUIRE(sink.read_all() == pem);
    }

    SECTION("Throws on an encrypted PEM file without a password, and does not prompt") {
        const std::string encrypted_pem = encrypt_private_key_pem(PrivateKey::generate_rsa(512), "secret");
        const fs::path path = fs::temp_directory_path() /
                              ("sslpkix_test_key_" + std::to_string(std::random_device{}()) + ".pem");
        {
            std::ofstream out(path, std::ios::binary);
            REQUIRE(out.good());
            out << encrypted_pem;
        }

        PromptRecorder recorder;
        CHECK_THROWS_AS(PrivateKey::from_file(path.string()), error::key::RuntimeError);
        fs::remove(path);
        REQUIRE(recorder.prompts() == 0);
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

        auto ed25519 = lookup_key_traits("ED25519");
        REQUIRE(ed25519.has_value());
        REQUIRE(std::holds_alternative<key_type_traits<sslpkix::traits::ED25519>>(*ed25519));

        auto ed448 = lookup_key_traits("ED448");
        REQUIRE(ed448.has_value());
        REQUIRE(std::holds_alternative<key_type_traits<sslpkix::traits::ED448>>(*ed448));

        auto x448 = lookup_key_traits("X448");
        REQUIRE(x448.has_value());
        REQUIRE(std::holds_alternative<key_type_traits<sslpkix::traits::X448>>(*x448));
    }

    SECTION("returns traits whose key type matches the name") {
        for (const char* name : {"ED25519", "ED448", "X25519", "X448"}) {
            CAPTURE(name);
            const int expected_type = OBJ_sn2nid(name);
            REQUIRE(expected_type != NID_undef);
            auto key_traits = lookup_key_traits(name);
            REQUIRE(key_traits.has_value());
            auto check_type = [expected_type](const auto& t) {
                REQUIRE(t.evp_pkey_type == expected_type);
                REQUIRE(static_cast<int>(t.key_type) == expected_type);
            };
            std::visit(check_type, *key_traits);
        }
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

TEST_CASE("Key accessors throw on a moved-from key", "[Key][null]") {
    auto require_accessors_throw = [](const PublicKey& key) {
        REQUIRE_THROWS_AS(key.bit_length(), std::logic_error);
        REQUIRE_THROWS_AS(key.type_name(), std::logic_error);
        REQUIRE_THROWS_AS(key.base_type(), std::logic_error);
        REQUIRE_THROWS_AS(key.can_sign(), std::logic_error);
        auto bio = BioWrapper(BIO_new(BIO_s_mem()));
        REQUIRE(bio);
        REQUIRE_THROWS_AS(key.print_ex(bio.get()), std::logic_error);
        REQUIRE_THROWS_AS(key.print(), std::logic_error);

        // Queries that are defined for a moved-from key keep their answers.
        REQUIRE_FALSE(key.has_handle());
        REQUIRE(key.handle() == nullptr);
        REQUIRE(key.algorithm() == KeyType::UNKNOWN);
    };

    SECTION("Moved-from PublicKey") {
        PublicKey key = PrivateKey::generate_ec().public_key();
        PublicKey other(std::move(key));
        require_accessors_throw(key);
    }

    SECTION("Moved-from PrivateKey") {
        auto key = PrivateKey::generate_rsa(512);
        PrivateKey other(std::move(key));
        require_accessors_throw(key);
        REQUIRE_THROWS_AS(key.public_key(), std::logic_error);
        auto bio = BioWrapper(BIO_new(BIO_s_mem()));
        REQUIRE_THROWS_AS(key.print_private_ex(bio.get()), std::logic_error);
        REQUIRE(other.bit_length() == 512);
    }
}
