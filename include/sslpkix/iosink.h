#pragma once

#include "sslpkix/exception.h"
#include <cstring>
#include <iostream>
#include <string>
#include <memory> // For std::unique_ptr
#include <functional>
#include <openssl/bio.h>
#include <openssl/err.h> // For ERR_clear_error

namespace sslpkix {

namespace error {
namespace iosink {
using BadAllocError = exception::BadAllocError;
using RuntimeError = exception::RuntimeError;
using InvalidArgumentError = exception::InvalidArgumentError;
using LogicError = exception::LogicError;
using IosBaseFailure = std::ios_base::failure;
} // namespace iosink
} // namespace error

class IoSink {
public:
    using handle_type = BIO;

    // Custom deleter for BIO handles
    struct Deleter {
        void operator()(BIO* bio) const noexcept {
            if (bio) {
                BIO_free(bio);
            }
        }
    };

    using handle_ptr = std::unique_ptr<BIO, Deleter>;

    IoSink() = default;
    virtual ~IoSink() = default;

    // Explicitly deleted copy/move operations
    IoSink(const IoSink&) = delete;
    IoSink& operator=(const IoSink&) = delete;
    IoSink(IoSink&&) = delete;
    IoSink& operator=(IoSink&&) = delete;

    handle_type* handle() const noexcept {
        return handle_.get();
    }

    virtual void close() noexcept {
        handle_.reset();
    }

    bool is_open() const noexcept {
        return static_cast<bool>(handle_);
    }

    virtual std::string read_all() const {
        return "";
    }

    virtual std::string source() const noexcept {
        return "<IoSink>";
    }

protected:
    void reset_handle(BIO* new_handle = nullptr) {
        handle_.reset(new_handle);
    }

private:
    handle_ptr handle_;
};

class FileSink : public IoSink {
public:
    // How many retryable BIO_read failures in a row read_all accepts before it throws.
    static constexpr int max_read_retries = 16;

    FileSink() = default;

    virtual void open(const std::string& filename, const std::string& mode) {
        ERR_clear_error();
        BIO* bio = BIO_new_file(filename.c_str(), mode.c_str());
        if (!bio) {
            throw error::iosink::RuntimeError("Failed to open file: " + filename);
        }

        reset_handle(bio);
        filename_ = filename;
    }

    // Overloaded version for C-style strings (for backward compatibility)
    virtual void open(const char* filename, const char* mode) {
        open(std::string(filename), std::string(mode));
    }

    virtual std::string read_all() const override {
        if (!is_open()) {
            throw error::iosink::RuntimeError("Cannot read from closed file: " + source());
        }

        ERR_clear_error();

        BIO* bio = handle();
        std::string result;
        char buffer[4096]; // 4KB buffer
        int retries = 0;

        while (true) {
            int bytesRead = BIO_read(bio, buffer, sizeof(buffer));
            if (bytesRead > 0) {
                result.append(buffer, bytesRead);
                retries = 0; // Progress was made, so start counting again
            } else if (bytesRead == 0) {
                break; // EOF
            } else {
                if (!BIO_should_retry(bio)) {
                    // BIO_read failed and it's not a retryable error
                    throw error::iosink::RuntimeError("BIO_should_retry failed on " + source());
                }
                // A file BIO should not ask for a retry. Give up after a few
                // attempts in a row without progress rather than spin forever.
                if (++retries > max_read_retries) {
                    throw error::iosink::RuntimeError("Gave up reading " + source() + " after " + std::to_string(max_read_retries) + " retries without progress");
                }
            }
        }

        return result;
    }

    std::string source() const noexcept override {
        return filename_;
    }

    void rewind() {
        seek(0);
    }

    void seek(long offset) {
        if (!is_open()) {
            throw error::iosink::LogicError("Cannot seek on closed file: " + source());
        }

        ERR_clear_error();
        int ret = BIO_seek(handle(), offset);
        if (ret == -1) {
            throw error::iosink::RuntimeError("Failed to seek to file offset " + std::to_string(offset) + " on " + source());
        }
    }

    int tell() const {
        if (!is_open()) {
            throw error::iosink::LogicError("Cannot tell on closed file: " + source());
        }

        ERR_clear_error();
        int ret = BIO_tell(handle());
        if (ret == -1) {
            throw error::iosink::RuntimeError("Failed to tell on file: " + source());
        }
        return ret;
    }

private:
    std::string filename_;
};

class MemorySink : public IoSink {
public:
    MemorySink() = default;

    // Opens a read-only memory BIO over a copy of `buffer`. The sink owns the copy,
    // so the caller's buffer may be freed or changed as soon as this returns.
    // With size == -1, `buffer` must be a NUL-terminated string.
    virtual void open_ro(const void* buffer, int size = -1) {
        if (!buffer) {
            throw error::iosink::InvalidArgumentError("Buffer cannot be null on " + source());
        }
        if (size == 0) {
            throw error::iosink::InvalidArgumentError("Size cannot be zero on " + source());
        }

        // Calculate size if not provided
        int actual_size = size;
        if (size == -1) {
            actual_size = static_cast<int>(std::strlen(static_cast<const char*>(buffer)));
            if (actual_size == 0) {
                throw error::iosink::InvalidArgumentError("Buffer cannot be empty (calculated size is zero) on " + source());
            }
        }

        // BIO_new_mem_buf does not copy the data, so the BIO must read from a buffer
        // that lives as long as it does. IoSink cannot be moved, so the address of
        // this allocation stays valid for the BIO's whole life.
        std::unique_ptr<char[]> owned(new char[actual_size]);
        std::memcpy(owned.get(), buffer, static_cast<size_t>(actual_size));

        ERR_clear_error();
        BIO* bio = BIO_new_mem_buf(owned.get(), actual_size);
        if (!bio) {
            throw error::iosink::BadAllocError("Failed to create read-only memory BIO on " + source());
        }

        // Free the old BIO before the old buffer it reads from.
        reset_handle(bio);
        buffer_ = std::move(owned);
        size_ = actual_size;
    }

    virtual void open_rw() {
        ERR_clear_error();
        BIO* bio = BIO_new(BIO_s_mem());
        if (!bio) {
            throw error::iosink::BadAllocError("Failed to create read-write memory BIO on " + source());
        }

        reset_handle(bio);
        buffer_.reset();
        size_ = 0;
    }

    void close() noexcept override {
        IoSink::close();
        buffer_.reset();
        size_ = 0;
    }

    virtual std::string read_all() const override {
        if (!is_open()) {
            throw error::iosink::LogicError("Cannot read from closed memory sink: " + source());
        }

        char* data = nullptr;
        int len = BIO_get_mem_data(handle(), &data);
        return std::string(data, len);
    }

    std::string source() const noexcept override {
        return "<MemorySink>";
    }

    // The sink's own copy of the data given to open_ro, or null when the sink
    // is closed or was opened with open_rw.
    const void* buffer() const noexcept { return buffer_.get(); }
    int size() const noexcept { return size_; }

private:
    std::unique_ptr<char[]> buffer_;
    int size_ = 0;
};

// Stream operators
IoSink& operator<<(IoSink& sink, const std::string& str);
IoSink& operator>>(IoSink& sink, std::string& str);
std::ostream& operator<<(std::ostream& stream, IoSink& sink);
std::istream& operator>>(std::istream& stream, IoSink& sink);

} // namespace sslpkix