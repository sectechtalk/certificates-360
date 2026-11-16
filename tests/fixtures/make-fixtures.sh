#!/usr/bin/env bash
# Regenerates the test certificates. Private keys live in a temp folder and are deleted; only certificates
# and the public-key hash are kept. Every name here is fake (example.test).
set -euo pipefail
cd "$(dirname "$0")"
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$t/ca.key" -subj "/CN=Fixture Root CA" -days 3650 \
  -addext basicConstraints=critical,CA:true -out ca.pem 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$t/k1.key"
for n in 1 2; do
  openssl req -new -key "$t/k1.key" -subj "/CN=app.example.test" -out "$t/l$n.csr"
  printf 'subjectAltName=DNS:app.example.test,DNS:www.example.test\nbasicConstraints=CA:false\n' > "$t/ext"
  openssl x509 -req -in "$t/l$n.csr" -CA ca.pem -CAkey "$t/ca.key" -set_serial $((1000+n)) -days $((n*200)) -extfile "$t/ext" -out "leaf$n.pem" 2>/dev/null
done
openssl ec -in "$t/k1.key" -pubout -outform DER 2>/dev/null | base64 -w0 > k1.spki.b64
