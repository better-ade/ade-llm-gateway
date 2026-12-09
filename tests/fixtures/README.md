# Test fixtures

`untrusted-selfsigned.cert.pem` and `untrusted-selfsigned.key.pem` are a throwaway, self-signed
P-256 certificate and its key, made for `tests/net.rs` (`upstream_only`). They protect nothing: the
test serves them from a fake upstream on 127.0.0.1 to show the gateway refuses a certificate no
bundled root vouches for. Never use them for anything else.

Made with:

    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -keyout untrusted-selfsigned.key.pem -out untrusted-selfsigned.cert.pem -days 36500 \
      -subj "/CN=ade-llm-gateway test upstream (untrusted)" \
      -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" \
      -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" \
      -addext "extendedKeyUsage=serverAuth"
