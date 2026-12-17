#include <catch2/catch_test_macros.hpp>

#include "sslpkix/exception.h"
#include "sslpkix/iosink.h"
#include "sslpkix/x509/cert.h"
#include "sslpkix/x509/key.h"

#include <openssl/err.h>
#include <new>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

using namespace sslpkix;

namespace {

// Queues an error that no sslpkix call raises, and returns its text as an exception reason would show it.
std::string queue_unrelated_error() {
    ERR_raise_data(ERR_LIB_USER, 42, "unrelated error");
    char text[256];
    ERR_error_string_n(ERR_peek_last_error(), text, sizeof(text));
    return text;
}

// Returns the reason of the exception that `operation` throws.
template <typename Operation>
std::string reason_of(Operation operation) {
    try {
        operation();
    } catch (const exception::RuntimeError& e) {
        return e.reason();
    }
    FAIL("The operation did not throw");
    return {};
}

} // namespace

TEST_CASE("Exception messages", "[exception]") {
    SECTION("what() appends the reason to the message") {
        const exception::RuntimeError e("Failed to sign", "bad key");
        REQUIRE(std::string(e.what()) == "Failed to sign. Reason: bad key");
        REQUIRE(e.reason() == "bad key");
    }

    SECTION("what() is the message alone when there is no reason") {
        const exception::RuntimeError e("Failed to sign", "");
        REQUIRE(std::string(e.what()) == "Failed to sign");
        REQUIRE(e.reason().empty());
    }

    SECTION("what() is composed once") {
        const exception::RuntimeError e("Failed to sign", "bad key");
        REQUIRE(e.what() == e.what());
    }

    SECTION("BadAllocError keeps its message and reason") {
        const exception::BadAllocError e("Failed to create new X509", "out of memory");
        REQUIRE(std::string(e.what()) == "Failed to create new X509. Reason: out of memory");
        REQUIRE(e.reason() == "out of memory");
        REQUIRE(e.what() == e.what());

        const std::bad_alloc& base = e;
        REQUIRE(std::string(base.what()) == "Failed to create new X509. Reason: out of memory");
    }

    SECTION("Copying cannot throw") {
        STATIC_REQUIRE(std::is_nothrow_copy_constructible_v<exception::RuntimeError>);
        STATIC_REQUIRE(std::is_nothrow_copy_constructible_v<exception::InvalidArgumentError>);
        STATIC_REQUIRE(std::is_nothrow_copy_constructible_v<exception::BadAllocError>);
    }

    SECTION("Copies and moved-from exceptions keep the message and reason") {
        exception::RuntimeError original("Failed to sign", "bad key");
        const exception::RuntimeError copy = original;
        REQUIRE(std::string(copy.what()) == "Failed to sign. Reason: bad key");
        REQUIRE(copy.reason() == "bad key");

        const exception::RuntimeError moved = std::move(original);
        REQUIRE(moved.reason() == "bad key");
        REQUIRE(original.reason() == "bad key");
        REQUIRE(std::string(original.what()) == "Failed to sign. Reason: bad key");

        exception::BadAllocError bad_alloc("Failed to create new X509", "out of memory");
        const exception::BadAllocError moved_bad_alloc = std::move(bad_alloc);
        REQUIRE(std::string(moved_bad_alloc.what()) == "Failed to create new X509. Reason: out of memory");
        REQUIRE(std::string(bad_alloc.what()) == "Failed to create new X509. Reason: out of memory");
        REQUIRE(bad_alloc.reason() == "out of memory");
    }
}

TEST_CASE("Exceptions and the OpenSSL error queue", "[exception]") {
    ERR_clear_error();

    SECTION("A runtime error takes the queue as its reason, and empties it") {
        const std::string unrelated = queue_unrelated_error();
        const exception::RuntimeError e("Failed");
        REQUIRE(e.reason().find(unrelated) != std::string::npos);
        REQUIRE(ERR_peek_error() == 0);
    }

    SECTION("A precondition error has no reason, and leaves the queue alone") {
        queue_unrelated_error();
        const exception::InvalidArgumentError e("Invalid key");
        REQUIRE(e.reason().empty());
        REQUIRE(std::string(e.what()) == "Invalid key");
        REQUIRE(ERR_peek_error() != 0);
    }

    SECTION("has_required_fields() queues nothing when it fails") {
        Certificate incomplete;
        REQUIRE_FALSE(incomplete.has_required_fields());
        REQUIRE(ERR_peek_error() == 0);

        // The next exception therefore has no OpenSSL reason.
        const exception::RuntimeError next("Failed");
        REQUIRE(next.reason().empty());
    }

    SECTION("has_required_fields() leaves earlier errors on the queue") {
        Certificate incomplete;
        queue_unrelated_error();
        const unsigned long queued = ERR_peek_last_error();
        REQUIRE_FALSE(incomplete.has_required_fields());
        REQUIRE(ERR_peek_error() == queued);
        REQUIRE(ERR_peek_last_error() == queued);
    }

    SECTION("A failed operation reports its own errors, not ones left by an earlier call") {
        // Everything is set up before the unrelated error is queued, because setting up clears the queue too.
        const std::string not_pem = "not a PEM document";
        MemorySink key_sink;
        key_sink.open_ro(not_pem.data(), static_cast<int>(not_pem.size()));
        MemorySink cert_sink;
        cert_sink.open_ro(not_pem.data(), static_cast<int>(not_pem.size()));
        Certificate cert;

        const std::string unrelated = queue_unrelated_error();
        const std::string key_reason = reason_of([&] { PublicKey::from_pem(key_sink); });
        REQUIRE_FALSE(key_reason.empty());
        REQUIRE(key_reason.find(unrelated) == std::string::npos);

        queue_unrelated_error();
        const std::string cert_reason = reason_of([&] { cert.load(cert_sink); });
        REQUIRE_FALSE(cert_reason.empty());
        REQUIRE(cert_reason.find(unrelated) == std::string::npos);
    }

    ERR_clear_error();
}

TEST_CASE("Exceptions keep the detail of each OpenSSL error", "[exception]") {
    ERR_clear_error();

    SECTION("errors() keeps each error's code, origin and detail") {
        ERR_raise_data(ERR_LIB_USER, 42, "unrelated error");
        const unsigned long code = ERR_peek_last_error();
        const exception::RuntimeError e("Failed");

        REQUIRE(e.errors().size() == 1);
        const auto& error = e.errors().front();
        REQUIRE(error.code == code);
        REQUIRE(ERR_GET_LIB(error.code) == ERR_LIB_USER);
        REQUIRE(ERR_GET_REASON(error.code) == 42);
        REQUIRE(error.data == "unrelated error");
        REQUIRE(error.line > 0);
        REQUIRE(error.file.find("test_exception.cpp") != std::string::npos);

        char text[256];
        ERR_error_string_n(code, text, sizeof(text));
        REQUIRE(error.text == std::string(text) + ":unrelated error");
        REQUIRE(e.reason() == error.text);

        const exception::RuntimeError copy = e;
        REQUIRE(copy.errors().size() == 1);
        REQUIRE(copy.errors().front().code == code);
    }

    SECTION("The reason joins several errors with \"; \", oldest first") {
        ERR_raise_data(ERR_LIB_USER, 1, "first");
        ERR_raise_data(ERR_LIB_USER, 2, "second");
        const exception::RuntimeError e("Failed");

        REQUIRE(e.errors().size() == 2);
        REQUIRE(e.reason() == e.errors()[0].text + "; " + e.errors()[1].text);
        REQUIRE(e.reason().back() != '\n');
        REQUIRE(std::string(e.what()) == "Failed. Reason: " + e.reason());
    }

    SECTION("BadAllocError keeps the errors too") {
        ERR_raise_data(ERR_LIB_USER, 42, "unrelated error");
        const exception::BadAllocError e("Failed");
        REQUIRE(e.errors().size() == 1);
        REQUIRE(e.errors().front().data == "unrelated error");
        REQUIRE(std::string(e.what()) == "Failed. Reason: " + e.reason());
    }

    SECTION("A reason given as text has no errors") {
        const exception::RuntimeError e("Failed", "bad key");
        REQUIRE(e.errors().empty());
        REQUIRE(e.reason() == "bad key");
    }

    SECTION("A library exception names the value OpenSSL rejected") {
        Certificate cert;
        std::string reason;
        std::vector<error::OpenSSLError> errors;
        try {
            cert.add_extension(NID_basic_constraints, "bogus:1");
        } catch (const exception::RuntimeError& e) {
            reason = e.reason();
            errors = e.errors();
        }
        REQUIRE(reason.find("name=bogus, value=1") != std::string::npos);
        REQUIRE_FALSE(errors.empty());
        REQUIRE(ERR_GET_LIB(errors.back().code) == ERR_LIB_X509V3);
    }

    ERR_clear_error();
}
