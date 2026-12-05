ROOT_KEYS_DIR=root_keys
ROOT_KEY_FILENAME=key.pem
ROOT_CERT_FILENAME=cert.pem

SERVER_CERT_FILENAME=chain.pem
SERVER_KEY_FILENAME=key.pem

ID=$1

openssl req \
    -outform PEM \
    -new \
    -newkey rsa:2048 \
        -noenc \
        -keyout "$SERVER_KEY_FILENAME" \
    -x509 \
        -days 365 \
        -CA "$ROOT_KEYS_DIR/$ROOT_CERT_FILENAME" \
        -CAkey "$ROOT_KEYS_DIR/$ROOT_KEY_FILENAME" \
        -subj "/CN=server.example.com" \
        -out "$SERVER_CERT_FILENAME"
