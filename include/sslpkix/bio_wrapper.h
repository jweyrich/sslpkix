#pragma once

#include <memory>
#include <openssl/bio.h>

namespace sslpkix {

/**
 * @brief Frees a BIO. Shared by `BioWrapper` and `IoSink`.
 */
struct BioDeleter {
    void operator()(BIO* bio) const noexcept {
        if (bio) {
            BIO_free(bio);
        }
    }
};

class BioWrapper {
public:
    explicit BioWrapper(BIO* bio) : _bio(bio) {}
    BioWrapper(const BioWrapper&) = delete;
    BioWrapper& operator=(const BioWrapper&) = delete;

    [[nodiscard]] BIO* get() const noexcept { return _bio.get(); }
    [[nodiscard]] explicit operator BIO*() const noexcept { return _bio.get(); }
    [[nodiscard]] explicit operator bool() const noexcept { return _bio != nullptr; }

    bool operator==(const BioWrapper& other) const noexcept {
        return _bio == other._bio;
    }

    bool operator==(const BIO* other) const noexcept {
        return _bio.get() == other;
    }

    bool operator!=(const BioWrapper& other) const noexcept {
        return _bio != other._bio;
    }

    bool operator!=(const BIO* other) const noexcept {
        return _bio.get() != other;
    }

private:
    std::unique_ptr<BIO, BioDeleter> _bio;
};

} // namespace sslpkix
