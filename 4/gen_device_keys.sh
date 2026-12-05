ROOT_KEYS_DIR=root_keys
ROOT_KEY_FILENAME=key.pem
ROOT_CERT_FILENAME=cert.pem

DEVICE_KEYS_DIR=device_keys
DEVICE_CERT_FILENAME=chain.pem
DEVICE_KEY_FILENAME=key.pem

ID=$1

mkdir "$DEVICE_KEYS_DIR"
openssl req \
    -outform PEM \
    -new \
    -newkey rsa:2048 \
        -noenc \
        -keyout "$DEVICE_KEYS_DIR/$DEVICE_KEY_FILENAME" \
    -x509 \
        -days 365 \
        -CA "$ROOT_KEYS_DIR/$ROOT_CERT_FILENAME" \
        -CAkey "$ROOT_KEYS_DIR/$ROOT_KEY_FILENAME" \
        -subj "/CN=device.mysupadupaiotcompany.com/" \
        -addext "subjectAltName=DNS:device.mysupadupaiotcompany.com,URI:iot://device/$ID" \
        -out "$DEVICE_KEYS_DIR/$DEVICE_CERT_FILENAME"
