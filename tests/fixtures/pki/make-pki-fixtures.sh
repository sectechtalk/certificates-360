#!/usr/bin/env bash
# Test PKI for the certificate/issuer tests: a root, a leaf with CDP/AIA/OCSP URLs (good), a revoked leaf, a CRL
# and OCSP responses. Private keys live in a temp folder and are deleted. All names are fake (example.test).
set -euo pipefail
cd "$(dirname "$0")"
export NAME=unused.example.test
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$t/ca.key" -subj "/CN=Fixture PKI Root" -days 3650 \
  -addext basicConstraints=critical,CA:true -addext keyUsage=critical,keyCertSign,cRLSign -addext subjectKeyIdentifier=hash -out root.pem 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$t/ocsp.key" -subj "/CN=unused" -days 1 -out /dev/null 2>/dev/null
mkdir -p "$t/db"; : > "$t/db/index.txt"; echo 1000 > "$t/db/serial"; echo 01 > "$t/db/crlnumber"
cat > "$t/ca.cnf" <<CNF
[ca]
default_ca = c
[c]
database = $t/db/index.txt
serial = $t/db/serial
crlnumber = $t/db/crlnumber
new_certs_dir = $t
certificate = root.pem
private_key = $t/ca.key
default_md = sha256
default_days = 365
default_crl_days = 7
policy = p
unique_subject = no
copy_extensions = none
[p]
commonName = supplied
[leaf]
basicConstraints = CA:false
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = DNS:\$ENV::NAME
crlDistributionPoints = URI:http://pki.example.test/root.crl
authorityInfoAccess = caIssuers;URI:http://pki.example.test/root.crt,OCSP;URI:http://ocsp.example.test
CNF
for n in good revoked; do
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$t/$n.key" -subj "/CN=$n.example.test" -out "$t/$n.csr" 2>/dev/null
  NAME=$n.example.test openssl ca -batch -config "$t/ca.cnf" -extensions leaf -in "$t/$n.csr" -out "$t/$n.full" 2>/dev/null
  openssl x509 -in "$t/$n.full" -out $n.pem
done
openssl ca -config "$t/ca.cnf" -revoke revoked.pem 2>/dev/null
openssl ca -config "$t/ca.cnf" -gencrl -out "$t/root.crl.pem" 2>/dev/null
openssl crl -in "$t/root.crl.pem" -outform DER -out root.crl
openssl x509 -in root.pem -outform DER -out root.der
for n in good revoked; do
  openssl ocsp -issuer root.pem -cert $n.pem -reqout "$t/$n.req" -no_nonce 2>/dev/null
  openssl ocsp -index "$t/db/index.txt" -rsigner root.pem -rkey "$t/ca.key" -CA root.pem -reqin "$t/$n.req" -respout ocsp-$n.der -ndays 7 2>/dev/null
done
