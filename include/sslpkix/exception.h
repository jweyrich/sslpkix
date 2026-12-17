#pragma once

#include <memory>
#include <new>
#include <stdexcept>
#include <string>
#include <type_traits>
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
 * The message, `what()`, is composed once, in the constructor: reading it does not allocate,
 * and threads can read it concurrently. Copying an exception does not allocate either.
 */
namespace exception {

namespace detail {

// Shared, so that copying an exception cannot throw.
using shared_string = std::shared_ptr<const std::string>;

inline shared_string make_shared_string(std::string str) {
    return std::make_shared<const std::string>(std::move(str));
}

inline std::string compose_what(const std::string& msg, const std::string& reason) {
    return reason.empty() ? msg : msg + ". Reason: " + reason;
}

/**
 * @brief The reason an exception of type `BaseType` gets when its thrower gives none.
 */
template <typename BaseType>
std::string default_reason() {
    if constexpr (std::is_base_of_v<std::logic_error, BaseType>) {
        return std::string();
    } else {
        return error::get_error_string();
    }
}

} // namespace detail

template <typename BaseType>
class BaseException : public BaseType {
public:
    /**
     * @param msg What failed.
     * @param reason Why it failed. Defaults to the OpenSSL error queue for the
     * `std::runtime_error` types, and to nothing for the `std::logic_error` types.
     */
    explicit BaseException(const std::string& msg, const std::string& reason = detail::default_reason<BaseType>())
        : BaseType(detail::compose_what(msg, reason)), _reason(detail::make_shared_string(reason)) {}

    // No move operations, so that a moved-from exception keeps its reason. Copying cannot throw.
    BaseException(const BaseException&) = default;
    BaseException& operator=(const BaseException&) = default;
    ~BaseException() override = default;

    const std::string& reason() const noexcept {
        return *_reason;
    }

private:
    detail::shared_string _reason;
};

// std::bad_alloc cannot hold a message, so this one keeps its own.
template <>
class BaseException<std::bad_alloc> : public std::bad_alloc {
public:
    /**
     * @param msg What failed.
     * @param reason Why it failed. Defaults to the OpenSSL error queue.
     */
    explicit BaseException(const std::string& msg, const std::string& reason = detail::default_reason<std::bad_alloc>())
        : std::bad_alloc(), _what(detail::make_shared_string(detail::compose_what(msg, reason))),
          _reason(detail::make_shared_string(reason)) {}

    // No move operations, so that a moved-from exception keeps its message. Copying cannot throw.
    BaseException(const BaseException&) = default;
    BaseException& operator=(const BaseException&) = default;
    ~BaseException() override = default;

    const char* what() const noexcept override {
        return _what->c_str();
    }

    const std::string& reason() const noexcept {
        return *_reason;
    }

private:
    detail::shared_string _what;
    detail::shared_string _reason;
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
