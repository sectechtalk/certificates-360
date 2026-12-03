Recorded-shape sample responses for the DigiCert and Sectigo collectors (tests/vendorca.test.mjs). Fictional values,
shaped like the vendors' published documentation, not captured from a live account:

* digicert-orders.json: GET /services/v2/order/certificate (dev.digicert.com, Services API > Orders > List orders):
  orders[] with id, certificate{id, common_name, dns_names, valid_till, days_remaining, signature_hash}, status,
  date_created, organization, validity_years, container, product{name_id, name, type}, plus page{total, limit, offset}.
* digicert-order-info.json: GET /services/v2/order/certificate/{order_id} (Orders > Order info): certificate with
  thumbprint, serial_number, valid_from, valid_till, ca_cert{id, name}.
* sectigo-list.json: GET /api/ssl/v3 (scm.devx.sectigo.com, List SSL Certificates). Sectigo publishes no response
  schema for this call; the items carry sslId (the documented sort/filter key) and commonName.
The certificate downloads use tests/fixtures/leaf1.pem.
