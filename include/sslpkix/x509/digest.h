#pragma once

#include "sslpkix/x509/key_details.h" // For KeyType
#include <stdexcept> // For std::invalid_argument
#include <openssl/opensslv.h>
#include <openssl/evp.h> // For EVP_MD

namespace sslpkix {

class Digest {
public:
    typedef EVP_MD handle_type;
    /**
     * Digest algorithms.
     *
     * Each enumerator has a fixed value that does not depend on which
     * algorithms the OpenSSL headers disable (OPENSSL_NO_*). Code built
     * against a different OpenSSL configuration therefore agrees on what
     * each value means. Never renumber an enumerator, and give a new one
     * the next unused value.
     */
    typedef enum {
        TYPE_NULL = 0,
#ifndef OPENSSL_NO_MD2
        TYPE_MD2 = 1,
#endif
#ifndef OPENSSL_NO_MD4
        TYPE_MD4 = 2,
#endif
#ifndef OPENSSL_NO_MD5
        TYPE_MD5 = 3,
        TYPE_MD5_SHA1 = 4,
#endif
#ifndef OPENSSL_NO_BLAKE2
        TYPE_BLAKE2B512 = 5,
        TYPE_BLAKE2S256 = 6,
#endif
        TYPE_SHA1 = 7,
        TYPE_SHA224 = 8,
        TYPE_SHA256 = 9,
        TYPE_SHA384 = 10,
        TYPE_SHA512 = 11,
        TYPE_SHA512_224 = 12,
        TYPE_SHA512_256 = 13,
        TYPE_SHA3_224 = 14,
        TYPE_SHA3_256 = 15,
        TYPE_SHA3_384 = 16,
        TYPE_SHA3_512 = 17,
        TYPE_SHAKE128 = 18,
        TYPE_SHAKE256 = 19,
#ifndef OPENSSL_NO_MDC2
        TYPE_MDC2 = 20,
#endif
#ifndef OPENSSL_NO_RMD160
        TYPE_RIPEMD160 = 21,
#endif
#ifndef OPENSSL_NO_WHIRLPOOL
        TYPE_WHIRLPOOL = 22,
#endif
#ifndef OPENSSL_NO_SM3
        TYPE_SM3 = 23,
#endif
    } type_e;
public:
    static const handle_type* handle(const char* name) {
        return EVP_get_digestbyname(name);
    }
    static const handle_type* handle(type_e digest) {
        switch (digest) {
            case TYPE_NULL: return EVP_md_null();
#ifndef OPENSSL_NO_MD2
            case TYPE_MD2: return EVP_md2();
#endif
#ifndef OPENSSL_NO_MD4
            case TYPE_MD4: return EVP_md4();
#endif
#ifndef OPENSSL_NO_MD5
            case TYPE_MD5: return EVP_md5();
            case TYPE_MD5_SHA1: return EVP_md5_sha1();
#endif
#ifndef OPENSSL_NO_BLAKE2
            case TYPE_BLAKE2B512: return EVP_blake2b512();
            case TYPE_BLAKE2S256: return EVP_blake2s256();
#endif
            case TYPE_SHA1: return EVP_sha1();
            case TYPE_SHA224: return EVP_sha224();
            case TYPE_SHA256: return EVP_sha256();
            case TYPE_SHA384: return EVP_sha384();
            case TYPE_SHA512: return EVP_sha512();
            case TYPE_SHA512_224: return EVP_sha512_224();
            case TYPE_SHA512_256: return EVP_sha512_256();
            case TYPE_SHA3_224: return EVP_sha3_224();
            case TYPE_SHA3_256: return EVP_sha3_256();
            case TYPE_SHA3_384: return EVP_sha3_384();
            case TYPE_SHA3_512: return EVP_sha3_512();
            case TYPE_SHAKE128: return EVP_shake128();
            case TYPE_SHAKE256: return EVP_shake256();
#ifndef OPENSSL_NO_MDC2
            case TYPE_MDC2: return EVP_mdc2();
#endif
#ifndef OPENSSL_NO_RMD160
            case TYPE_RIPEMD160: return EVP_ripemd160();
#endif
#ifndef OPENSSL_NO_WHIRLPOOL
            case TYPE_WHIRLPOOL: return EVP_whirlpool();
#endif
#ifndef OPENSSL_NO_SM3
            case TYPE_SM3: return EVP_sm3();
#endif
            default: throw std::invalid_argument("Unhandled digest type");
        }
    }

    /**
     * Whether a signature made with a key of this type takes a caller-chosen digest.
     *
     * Ed25519 and Ed448 hash the message internally (SHA-512 and SHAKE256), and
     * OpenSSL rejects any digest passed for them.
     */
    static bool key_accepts_digest(KeyType key_type) {
        return !(key_type == KeyType::ED25519 || key_type == KeyType::ED448);
    }

    /**
     * The digest to pass to X509_sign or X509_REQ_sign for a key of this type.
     *
     * Returns nullptr for Ed25519 and Ed448 keys, ignoring `digest`.
     * Returns handle(digest) for every other key type.
     */
    static const handle_type* for_signing(KeyType key_type, type_e digest) {
        return key_accepts_digest(key_type) ? handle(digest) : nullptr;
    }
};

} // namespace sslpkix
