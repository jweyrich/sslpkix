#pragma once

#include <cstdio>
#include <string>
#include <vector>

namespace sslpkix {

namespace error {

/**
 * @brief One entry of OpenSSL's error queue.
 */
struct OpenSSLError {
    /// The packed error code. `ERR_GET_LIB` and `ERR_GET_REASON` take it apart.
    unsigned long code = 0;
    /// The code as `ERR_error_string_n` formats it, followed by `data` when there is any,
    /// for example "error:1100006A:X509 V3 routines::invalid name:name=bogus, value=1".
    std::string text;
    /// The OpenSSL function that raised the error, or empty if OpenSSL did not record it.
    std::string function;
    /// The OpenSSL source file and line that raised the error, or empty and 0.
    std::string file;
    int line = 0;
    /// Detail that OpenSSL added to the error, such as the value it rejected, or empty.
    std::string data;
};

/**
 * @brief Removes every error from the calling thread's OpenSSL error queue and returns them, oldest first.
 * @throws `std::bad_alloc` if the errors cannot be copied.
 */
std::vector<OpenSSLError> take_errors();

/**
 * @brief Joins the `text` of each error with "; ".
 * @throws `std::bad_alloc` if the text cannot be allocated.
 */
std::string to_string(const std::vector<OpenSSLError>& errors);

/**
 * @brief Removes every error from the calling thread's OpenSSL error queue and returns them as text,
 * as `to_string(take_errors())` does.
 * @throws `std::bad_alloc` if the text cannot be allocated.
 */
std::string get_error_string(void);

void print_errors(FILE* file) noexcept;

} // namespace error

} // namespace sslpkix
