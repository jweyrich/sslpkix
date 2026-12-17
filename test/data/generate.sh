#!/bin/sh
#
# Regenerates the certificate chain in this directory. The tests read the
# committed PEM files, so run this only to change the chain, and update the
# expected values in test/test_cert_data.cpp to match.
#
# The leaf has the traits of a certificate a public CA issues, which
# certificates built in the tests lack:
#   - a 128-bit serial with the top bit set (17 DER bytes),
#   - a UTF-8 subject with no commonName (the host name is in subjectAltName),
#   - an issuer that is an intermediate CA, not the root,
#   - subjectKeyIdentifier and authorityKeyIdentifier extensions.
#
# The private keys are discarded. Each certificate is valid for 100 years.

set -eu

cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

days=36500

cat > "$tmp/ext.cnf" <<'EOF'
[root]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash

[intermediate]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always

[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = DNS:www.example.com.br, DNS:example.com.br
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF

# Root CA: RSA 2048, self-signed.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$tmp/root.key"
openssl req -new -utf8 -key "$tmp/root.key" \
	-subj "/C=BR/O=sslpkix Test PKI/CN=sslpkix Test Root CA" \
	-out "$tmp/root.csr"
openssl x509 -req -in "$tmp/root.csr" -signkey "$tmp/root.key" \
	-sha256 -days "$days" -set_serial 1 \
	-extfile "$tmp/ext.cnf" -extensions root \
	-out root-ca.pem

# Intermediate CA: EC P-256, issued by the root.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tmp/intermediate.key"
openssl req -new -utf8 -key "$tmp/intermediate.key" \
	-subj "/C=BR/O=sslpkix Test PKI/CN=sslpkix Test Intermediate CA" \
	-out "$tmp/intermediate.csr"
openssl x509 -req -in "$tmp/intermediate.csr" -CA root-ca.pem -CAkey "$tmp/root.key" \
	-sha256 -days "$days" -set_serial 2 \
	-extfile "$tmp/ext.cnf" -extensions intermediate \
	-out intermediate-ca.pem

# Leaf: EC P-256, issued by the intermediate.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tmp/leaf.key"
openssl req -new -utf8 -key "$tmp/leaf.key" \
	-subj "/C=BR/ST=São Paulo/L=São Paulo/O=Comércio Exemplo Ltda./OU=Tecnologia da Informação" \
	-out "$tmp/leaf.csr"
openssl x509 -req -in "$tmp/leaf.csr" -CA intermediate-ca.pem -CAkey "$tmp/intermediate.key" \
	-sha256 -days "$days" -set_serial 0x9A3B00112233445566778899AABBCCDD \
	-extfile "$tmp/ext.cnf" -extensions leaf \
	-out leaf.pem
