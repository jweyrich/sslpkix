#pragma once

#include <memory>
#include <new>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>
#include "sslpkix/error.h"

namespace sslpkix {

/**
 * Exceptions and the OpenSSL error queue.
 *
 * An exception that reports a failed OpenSSL call (`RuntimeError`, `BadAllocError` and the
 * other `std::runtime_error` types) takes the calling thread's OpenSSL error queue as its
 * reason, and empties the queue. Every operation that can fail inside OpenSSL clears the queue
 * before its first OpenSSL call, so the reason names only errors from that operation, not
 * ones left by an earlier call.
 *
 * An exception that reports a broken precondition (`InvalidArgumentError`, `LogicError` and the
 * other `std::logic_error` types) has an empty reason and leaves the queue alone, because no
 * OpenSSL call failed.
 *
 * `reason()` is the text of the OpenSSL errors, oldest first and joined with "; ". Each one
 * includes the detail OpenSSL added to it, such as the value it rejected. `errors()` keeps each
 * error's code, function, file and line too, so callers can check `ERR_GET_REASON`.
 *
 * The message, `what()`, is composed once, in the constructor: reading it does not allocate,
 * and threads can read it concurrently. Copying an exception does not allocate either.
 */
namespace exception {

namespace detail {

/**
 * @brief What an exception keeps besides the message of its standard base.
 */
struct Details {
    std::string reason;
    std::vector<error::OpenSSLError> errors;
    // The full message, for std::bad_alloc, which cannot hold one.
    std::string what;
};

// Shared, so that copying an exception cannot throw.
using shared_details = std::shared_ptr<const Details>;

inline std::string compose_what(const std::string& msg, const std::string& reason) {
    return reason.empty() ? msg : msg + ". Reason: " + reason;
}

inline Details from_errors(std::vector<error::OpenSSLError> errors) {
    Details details;
    details.reason = error::to_string(errors);
    details.errors = std::move(errors);
    return details;
}

/**
 * @brief The OpenSSL errors an exception of type `BaseType` gets when its thrower gives no reason.
 */
template <typename BaseType>
std::vector<error::OpenSSLError> default_errors() {
    if constexpr (std::is_base_of_v<std::logic_error, BaseType>) {
        return {};
    } else {
        return error::take_errors();
    }
}

} // namespace detail

template <typename BaseType>
class BaseException : public BaseType {
public:
    /**
     * @brief The reason is the OpenSSL error queue for the `std::runtime_error` types, and nothing
     * for the `std::logic_error` types.
     * @param msg What failed.
     */
    explicit BaseException(const std::string& msg)
        : BaseException(msg, detail::default_errors<BaseType>()) {}

    /**
     * @brief The reason is `errors`, as `error::to_string` formats them.
     */
    explicit BaseException(const std::string& msg, std::vector<error::OpenSSLError> errors)
        : BaseException(msg, detail::from_errors(std::move(errors))) {}

    /**
     * @brief A reason that does not come from the OpenSSL error queue. `errors()` is empty.
     */
    explicit BaseException(const std::string& msg, const std::string& reason)
        : BaseException(msg, detail::Details{reason, {}, {}}) {}

    // No move operations, so that a moved-from exception keeps its reason. Copying cannot throw.
    BaseException(const BaseException&) = default;
    BaseException& operator=(const BaseException&) = default;
    ~BaseException() override = default;

    const std::string& reason() const noexcept {
        return _details->reason;
    }

    /**
     * @brief The OpenSSL errors behind the reason, oldest first. Empty when the reason did not
     * come from OpenSSL's error queue.
     */
    const std::vector<error::OpenSSLError>& errors() const noexcept {
        return _details->errors;
    }

private:
    BaseException(const std::string& msg, detail::Details details)
        : BaseType(detail::compose_what(msg, details.reason)),
          _details(std::make_shared<const detail::Details>(std::move(details))) {}

    detail::shared_details _details;
};

// std::bad_alloc cannot hold a message, so this one keeps its own.
template <>
class BaseException<std::bad_alloc> : public std::bad_alloc {
public:
    /**
     * @brief The reason is the OpenSSL error queue.
     * @param msg What failed.
     */
    explicit BaseException(const std::string& msg)
        : BaseException(msg, detail::default_errors<std::bad_alloc>()) {}

    /**
     * @brief The reason is `errors`, as `error::to_string` formats them.
     */
    explicit BaseException(const std::string& msg, std::vector<error::OpenSSLError> errors)
        : BaseException(msg, detail::from_errors(std::move(errors))) {}

    /**
     * @brief A reason that does not come from the OpenSSL error queue. `errors()` is empty.
     */
    explicit BaseException(const std::string& msg, const std::string& reason)
        : BaseException(msg, detail::Details{reason, {}, {}}) {}

    // No move operations, so that a moved-from exception keeps its message. Copying cannot throw.
    BaseException(const BaseException&) = default;
    BaseException& operator=(const BaseException&) = default;
    ~BaseException() override = default;

    const char* what() const noexcept override {
        return _details->what.c_str();
    }

    const std::string& reason() const noexcept {
        return _details->reason;
    }

    /**
     * @brief The OpenSSL errors behind the reason, oldest first. Empty when the reason did not
     * come from OpenSSL's error queue.
     */
    const std::vector<error::OpenSSLError>& errors() const noexcept {
        return _details->errors;
    }

private:
    BaseException(const std::string& msg, detail::Details details)
        : std::bad_alloc(), _details(with_what(msg, std::move(details))) {}

    static detail::shared_details with_what(const std::string& msg, detail::Details details) {
        details.what = detail::compose_what(msg, details.reason);
        return std::make_shared<const detail::Details>(std::move(details));
    }

    detail::shared_details _details;
};

using BadAllocError = BaseException<std::bad_alloc>;
using DomainError = BaseException<std::domain_error>;
using InvalidArgumentError = BaseException<std::invalid_argument>;
using LengthError = BaseException<std::length_error>;
using LogicError = BaseException<std::logic_error>;
using OutOfRangeError = BaseException<std::out_of_range>;
using OverflowError = BaseException<std::overflow_error>;
using RangeError = BaseException<std::range_error>;
using RuntimeError = BaseException<std::runtime_error>;
using UnderflowError = BaseException<std::underflow_error>;

} // namespace exception

} // namespace sslpkix
