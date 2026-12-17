#include "sslpkix/error.h"
#include <openssl/err.h>
#include <string>
#include <vector>

namespace sslpkix {

namespace error {

std::vector<OpenSSLError> take_errors() {
    std::vector<OpenSSLError> errors;
    const char* file = nullptr;
    int line = 0;
    const char* function = nullptr;
    const char* data = nullptr;
    int flags = 0;
    unsigned long code;

    while ((code = ERR_get_error_all(&file, &line, &function, &data, &flags)) != 0) {
        OpenSSLError error;
        error.code = code;
        error.function = function ? function : "";
        error.file = file ? file : "";
        error.line = line;
        // Without ERR_TXT_STRING, `data` is not text.
        if (data && (flags & ERR_TXT_STRING)) {
            error.data = data;
        }

        char text[256];
        ERR_error_string_n(code, text, sizeof(text));
        error.text = text;
        if (!error.data.empty()) {
            error.text += ":" + error.data;
        }

        errors.push_back(std::move(error));
    }

    return errors;
}

std::string to_string(const std::vector<OpenSSLError>& errors) {
    std::string result;
    for (const auto& error : errors) {
        if (!result.empty()) {
            result += "; ";
        }
        result += error.text;
    }
    return result;
}

std::string get_error_string(void) {
    return to_string(take_errors());
}

void print_errors(FILE* file) noexcept {
    ERR_print_errors_fp(file);
}

} // namespace error

} // namespace sslpkix
