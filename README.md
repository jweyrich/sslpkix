# sslpkix

A dead-simple C++ wrapper over OpenSSL 3 for X.509 certificates, CSRs and keys.

# Dependencies

OpenSSL 3.0.0 or newer.

# How to build

Configure and build everything (library + tests):

```bash
# Configure it (will automatically download Catch2).
# The default build type is RelWithDebInfo.
cmake -B build -S .
# Alternatively, configure it for debugging
cmake -B build -S . -DCMAKE_BUILD_TYPE=Debug
# Or for debugging with AddressSanitizer (GCC or Clang only).
# Do not install this build: the library then needs the ASan runtime.
cmake -B build -S . -DCMAKE_BUILD_TYPE=Debug -DSSLPKIX_ENABLE_ASAN=ON
# Or build only the library, without downloading Catch2
cmake -B build -S . -DSSLPKIX_BUILD_TESTS=OFF

# Build library and tests
cmake --build build
```

Run all tests or use CTest to run individual test cases:

```bash
# Run all tests
cmake --build build --target test-run

# Or use CTest to run individual test cases
cd build && ctest --verbose
```

Run the formatting and static analysis checks that CI runs. They need [cppcheck](https://cppcheck.sourceforge.io/), and clang-format 18.1.8 or [uv](https://docs.astral.sh/uv/) or [pipx](https://pipx.pypa.io/) to run it:

```bash
ci/check-quality.sh
# Reformat the files that fail the formatting check
ci/check-quality.sh --fix format
```

# Usage

Call `sslpkix::initialize()` once, before any other sslpkix call. This example
creates a self-signed certificate and saves it as PEM:

```cpp
#include <sslpkix/sslpkix.h>

int main() {
    sslpkix::initialize(); // Must come before any other sslpkix call.

    auto key = sslpkix::PrivateKey::generate_ec(); // P-256

    sslpkix::CertificateName name;
    name.set_common_name("example.com");

    sslpkix::Certificate cert;
    cert.set_version(sslpkix::Certificate::Version::v3);
    cert.set_serial(1);
    cert.set_valid_since(0);   // now
    cert.set_valid_until(365); // a year from now
    cert.set_subject(name);
    cert.set_issuer(name);     // self-signed: the issuer is the subject
    cert.set_pubkey(key);
    cert.add_extension(NID_basic_constraints, "critical,CA:TRUE");
    cert.sign(key);            // SHA-256 by default

    sslpkix::FileSink sink;
    sink.open("cert.pem", "w");
    cert.save(sink);
}
```

Keys, certificates and certificate requests also convert to and from PEM strings
and DER bytes, with no sink:

```cpp
std::string pem = cert.to_pem();
std::vector<unsigned char> der = cert.to_der();
auto same_cert = sslpkix::Certificate::from_der(der);

std::string key_pem = key.to_pem_private();                  // PKCS#8
std::vector<unsigned char> key_der = key.to_der_private();   // PKCS#8
auto same_key = sslpkix::PrivateKey::from_der(key_der);      // optional password
auto public_der = key.to_der();                              // SubjectPublicKeyInfo
```

Errors are reported by throwing exceptions. In a CMake project, link the
installed library with `find_package(sslpkix)` and `target_link_libraries(app PRIVATE sslpkix::sslpkix)`.

# Documentation

The API documentation for the master branch is published at <https://jweyrich.github.io/sslpkix/>.

It is generated using Doxygen. To generate it locally:

```bash
# Install Doxygen (if not already installed)
# On macOS: brew install doxygen
# On Ubuntu/Debian: sudo apt-get install doxygen
# On Windows: Download from https://www.doxygen.nl/

# Generate documentation
cmake --build build --target docs
```

The generated documentation will be available in `build/docs/html/index.html`.

# License

This software is released under the Modified BSD License.
