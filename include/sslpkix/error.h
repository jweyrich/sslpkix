#pragma once

#include <string>

namespace sslpkix {

namespace error {

/**
 * @brief Removes every error from the calling thread's OpenSSL error queue and returns them as text.
 * @throws `std::bad_alloc` if the text cannot be allocated.
 */
std::string get_error_string(void);
void print_errors(FILE* file) noexcept;

} // namespace error

} // namespace sslpkix
