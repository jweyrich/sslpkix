// The public headers inline libcrypto calls, so compiling and linking this file
// needs OpenSSL's headers and libcrypto even though it names neither.
#include <sslpkix/sslpkix.h>

int main() {
    sslpkix::initialize();

    sslpkix::PrivateKey key(sslpkix::factory::generate_key_ec(),
                            sslpkix::ResourceOwnership::Transfer);

    sslpkix::Certificate cert;
    cert.set_pubkey(key);
    cert.set_valid_since(0);
    cert.set_valid_until(1);
    cert.sign(key);

    return cert.matches_private_key(key) ? 0 : 1;
}
