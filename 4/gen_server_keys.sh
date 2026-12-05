ROOT_KEYS_DIR=root_keys
ROOT_KEY_FILENAME=key.pem
ROOT_CERT_FILENAME=cert.pem

SERVER_KEYS_DIR=server_keys
SERVER_CERT_FILENAME=chain.pem
SERVER_KEY_FILENAME=key.pem

ID=$1

mkdir "$SERVER_KEYS_DIR"
openssl req \
    -outform PEM \
    -new \
    -newkey rsa:2048 \
        -noenc \
        -keyout "$SERVER_KEYS_DIR/$SERVER_KEY_FILENAME" \
    -x509 \
        -days 365 \
        -CA "$ROOT_KEYS_DIR/$ROOT_CERT_FILENAME" \
        -CAkey "$ROOT_KEYS_DIR/$ROOT_KEY_FILENAME" \
        -subj "/CN=server.mysupadupaiotcompany.com/" \
        -addext "subjectAltName=DNS:server.mysupadupaiotcompany.com,URI:iot://server/$ID" \
        -out "$SERVER_KEYS_DIR/$SERVER_CERT_FILENAME"
