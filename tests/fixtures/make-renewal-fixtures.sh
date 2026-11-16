#!/bin/sh
# Renewal test fixtures: a throwaway "Renewal Fixture CA", a CSR for web01.contoso.example (renew.csr), the
# certificate that CA issues for that CSR's key (renew-issued.pem), and a CSR on another key (other.csr).
# No private key is kept. Run from tests/fixtures: sh make-renewal-fixtures.sh
set -eu
t=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$t/ca.key" -subj "/CN=Renewal Fixture CA" -days 3650 \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out rca.pem 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -keyout "$t/leaf.key" -subj "/CN=web01.contoso.example" \
  -addext "subjectAltName=DNS:web01.contoso.example" -out renew.csr 2>/dev/null
printf 'subjectAltName=DNS:web01.contoso.example\nsubjectKeyIdentifier=hash\n' > "$t/ext"
openssl x509 -req -in renew.csr -CA rca.pem -CAkey "$t/ca.key" -CAcreateserial -days 90 -extfile "$t/ext" -out renew-issued.pem 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -keyout "$t/other.key" -subj "/CN=web01.contoso.example" -out other.csr 2>/dev/null
rm -rf "$t" rca.srl
