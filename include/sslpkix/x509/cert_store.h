#pragma once

#include "sslpkix/exception.h"
#include "sslpkix/x509/cert.h"
#include <memory> // For std::unique_ptr and std::move
#include <openssl/x509_vfy.h> // For X509_STORE_CTX
#include <openssl/err.h> // For ERR_clear_error

namespace sslpkix {

namespace error {
namespace cert_store {
using BadAllocError = exception::BadAllocError;
using RuntimeError = exception::RuntimeError;
using LogicError = exception::LogicError;
} // namespace cert_store

namespace cert_store_context {
using BadAllocError = exception::BadAllocError;
using InvalidArgumentError = exception::InvalidArgumentError;
using RuntimeError = exception::RuntimeError;
} // namespace cert_store_context

namespace cert_verifier {
using InvalidArgumentError = exception::InvalidArgumentError;
class RuntimeError : public exception::RuntimeError {
public:
    explicit RuntimeError(const X509_STORE_CTX* ctx, const std::string& msg)
        : ::sslpkix::exception::RuntimeError(msg, make_error_string(ctx)) {}

private:
    // Static: it is called from the base-class initializer, before the object exists.
    static std::string make_error_string(const X509_STORE_CTX* ctx) {
        int err = X509_STORE_CTX_get_error(ctx);
        return X509_verify_cert_error_string(err);
    }
};
} // namespace cert_verifier
} // namespace error

class CertificateStore {
public:
    // Custom deleters for OpenSSL X509_STORE
    struct Deleter {
        void operator()(X509_STORE* store) const noexcept {
            if (store) {
                X509_STORE_free(store);
            }
        }
    };

    // More info at http://www.umich.edu/~x509/ssleay/x509_store.html
    using handle_type = X509_STORE;
    using handle_ptr = std::unique_ptr<handle_type, Deleter>;

public:
    CertificateStore() {
        ERR_clear_error();
        auto new_handle = handle_ptr(X509_STORE_new(), Deleter());
        if (!new_handle) {
            throw error::cert_store::BadAllocError("Failed to create certificate store");
        }

        // No verify callback is installed, so OpenSSL's default rules decide
        // every verification error. The callback that was once copied from
        // the `openssl verify` app accepted expired certificates and non-CA
        // issuers.

        _handle = std::move(new_handle);
    }

    // Move constructor and assignment
    CertificateStore(CertificateStore&&) = default;
    CertificateStore& operator=(CertificateStore&&) = default;

    // Explicitly delete copy operations (non-copyable)
    CertificateStore(const CertificateStore&) = delete;
    CertificateStore& operator=(const CertificateStore&) = delete;

    ~CertificateStore() = default;

    inline handle_type* handle() const noexcept {
        return _handle.get();
    }

    inline bool has_handle() const noexcept {
        return _handle.get() != nullptr;
    }

    /**
     * @brief Sets the verification flags (`X509_V_FLAG_*`) of the store.
     *
     * @throws error::cert_store::LogicError if the store has no handle (for example, after a move).
     * @throws error::cert_store::RuntimeError if OpenSSL fails to set the flags.
     */
    void set_flags(long flags) {
        if (!_handle) {
            throw error::cert_store::LogicError("Certificate store handle is null");
        }

        ERR_clear_error();
        if (X509_STORE_set_flags(_handle.get(), flags) != 1) {
            throw error::cert_store::RuntimeError("Failed to set certificate store flags");
        }
    }

    /*
    // More info at http://www.openssl.org/docs/crypto/X509_VERIFY_PARAM_set_flags.html
    bool set_param(const X509_VERIFY_PARAM* param) {
        if (!_handle) {
            return false;
        }

        // auto param = std::unique_ptr<X509_VERIFY_PARAM, decltype(&X509_VERIFY_PARAM_free)>(..., X509_VERIFY_PARAM_free);
        // if (!param) {
        //     throw error::cert_store::BadAllocError("Failed to create new verify parameter");
        // }
        int ret = X509_STORE_set1_param(_handle.get(), param);
        if (ret != 1) {
            throw error::cert_store::RuntimeError("Failed to set verify parameter");
        }
        return true;
    }
    */

    bool add_trusted_cert(Certificate& cert) {
        if (!_handle) {
            return false;
        }

        int ret = X509_STORE_add_cert(_handle.get(), cert.handle());
        return ret != 0;
    }

private:
    handle_ptr _handle;
};

class CertificateStoreContext {
public:
    // Custom deleters for OpenSSL X509_STORE_CTX
    struct Deleter {
        void operator()(X509_STORE_CTX* ctx) const noexcept {
            if (ctx) {
                X509_STORE_CTX_cleanup(ctx);
                X509_STORE_CTX_free(ctx);
            }
        }
    };

    // More info at http://www.umich.edu/~x509/ssleay/x509_store_ctx.html
    using handle_type = X509_STORE_CTX;
    using handle_ptr = std::unique_ptr<handle_type, Deleter>;

public:
    /**
     * Create a context for `store`.
     *
     * The context takes its own reference to the store's `X509_STORE` (`X509_STORE_up_ref`),
     * so it stays valid when `store` is moved or destroyed. Both share that `X509_STORE`, so
     * certificates trusted through `store`, or the store it was moved to, are seen here too.
     *
     * @throws error::cert_store_context::InvalidArgumentError if `store` has no handle.
     */
    CertificateStoreContext(const CertificateStore& store) {
        if (!store.has_handle()) {
            throw error::cert_store_context::InvalidArgumentError("Certificate store has no handle");
        }

        ERR_clear_error();
        auto new_handle = handle_ptr(X509_STORE_CTX_new(), Deleter());
        if (!new_handle) {
            throw error::cert_store_context::BadAllocError("Failed to create certificate store context");
        }

        if (X509_STORE_up_ref(store.handle()) != 1) {
            throw error::cert_store_context::RuntimeError("Failed to take a reference to the certificate store");
        }
        auto new_store = store_ptr(store.handle());

        int ret = X509_STORE_CTX_init(new_handle.get(), new_store.get(), nullptr, nullptr);
        if (!ret) {
            throw error::cert_store_context::RuntimeError("Failed to initialize certificate store context");
        }

        _store = std::move(new_store);
        _handle = std::move(new_handle);
    }

    // Explicitly delete move operations (non-movable)
    CertificateStoreContext(CertificateStoreContext&&) = delete;
    CertificateStoreContext& operator=(CertificateStoreContext&&) = delete;

    // Explicitly delete copy operations (non-copyable)
    CertificateStoreContext(const CertificateStoreContext&) = delete;
    CertificateStoreContext& operator=(const CertificateStoreContext&) = delete;

    ~CertificateStoreContext() = default;

    inline handle_type* handle() const noexcept {
        return _handle.get();
    }

    inline bool has_handle() const noexcept {
        return _handle.get() != nullptr;
    }

protected:
    // The `X509_STORE` this context holds a reference to.
    CertificateStore::handle_type* store_handle() const noexcept {
        return _store.get();
    }

private:
    using store_ptr = CertificateStore::handle_ptr;

    // Declared before `_handle`, so the store is released after the context that uses it.
    store_ptr _store;
    handle_ptr _handle;

    friend class CertificateVerifier;
};

class CertificateVerifier {
public:
    CertificateVerifier() : _store(), _store_ctx(_store) {}

    /**
     * Verify `cert` against the trusted certificates in `store()`.
     *
     * @param cert      The certificate to verify.
     * @param flags     `X509_V_FLAG_*` values, added to the store's flags for this call.
     * @param purpose   An `X509_PURPOSE_*` value, or a negative value to check no purpose.
     * @param untrusted Intermediate certificates used to build the chain, but not trusted
     *                  as anchors. The caller keeps ownership, and may pass `nullptr`.
     * @return `true` if the certificate verifies, `false` if it does not. `last_error()`
     *         then gives the `X509_V_ERR_*` reason.
     * @throws error::cert_verifier::InvalidArgumentError if `cert` has no handle or
     *         `purpose` is unknown.
     * @throws error::cert_verifier::RuntimeError if verification could not be carried out.
     *
     * More info: https://docs.openssl.org/master/man1/openssl-verification-options/
     */
    bool verify(
        Certificate& cert,
        unsigned long flags = 0,
        int purpose = -1,
        STACK_OF(X509)* untrusted = nullptr) {
        const auto store = _store_ctx.store_handle();
        const auto ctx = _store_ctx.handle();

        if (!store || !ctx) {
            throw error::cert_verifier::InvalidArgumentError("Invalid store or context");
        }
        if (!cert.has_handle()) {
            throw error::cert_verifier::InvalidArgumentError("Certificate has no handle");
        }

        // Reset the state left by a previous call before reusing the context.
        X509_STORE_CTX_cleanup(ctx);
        _last_error = X509_V_OK;

        if (X509_STORE_CTX_init(ctx, store, cert.handle(), untrusted) != 1) {
            throw error::cert_verifier::RuntimeError(ctx, "Failed to initialize certificate store context");
        }

        if (flags != 0) {
            X509_VERIFY_PARAM_set_flags(X509_STORE_CTX_get0_param(ctx), flags);
        }

        if (purpose >= 0) {
            ERR_clear_error();
            if (X509_STORE_CTX_set_purpose(ctx, purpose) != 1) {
                // A precondition error takes no reason by default, but OpenSSL found this one: keep its error.
                throw error::cert_verifier::InvalidArgumentError("Unknown certificate purpose", error::take_errors());
            }
        }

        const int ret = X509_verify_cert(ctx);
        _last_error = X509_STORE_CTX_get_error(ctx);
        if (ret < 0) {
            throw error::cert_verifier::RuntimeError(ctx, "Certificate verification could not be performed");
        }

        return ret == 1;
    }

    /**
     * The `X509_V_ERR_*` code of the last `verify()` call, or `X509_V_OK` if it succeeded.
     */
    int last_error() const noexcept {
        return _last_error;
    }

    /**
     * A human-readable description of `last_error()`.
     */
    const char* last_error_string() const noexcept {
        return X509_verify_cert_error_string(_last_error);
    }

    const CertificateStore& store() const noexcept {
        return _store;
    }

    CertificateStore& store() noexcept {
        return _store;
    }

    const CertificateStoreContext& store_ctx() const noexcept {
        return _store_ctx;
    }

    CertificateStoreContext& store_ctx() noexcept {
        return _store_ctx;
    }

private:
    CertificateStore _store;
    CertificateStoreContext _store_ctx;
    int _last_error = X509_V_OK;
};

} // namespace sslpkix