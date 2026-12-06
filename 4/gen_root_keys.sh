#!/bin/bash

KEYS_DIR=root_keys
KEY_FILENAME=key.pem
CERT_FILENAME=cert.pem

SERVER_CERT_OUTPUT=server/resources/cert.der
DEVICE_CERT_OUTPUT=test_client/resources/cert.der
REAL_DEVICE_CERT_OUTPUT=client/app/src/main/res/raw/ca.crt

mkdir "$KEYS_DIR"
openssl req \
    -outform PEM \
    -newkey rsa:2048 \
        -noenc \
        -keyout "$KEYS_DIR/$KEY_FILENAME" \
    -x509 \
        -days 365 \
        -subj "/C=RU/ST=Novosibirsk Oblast/L=Novosibirsk/O=MySupaDupaIoTCompany Ltd." \
        -out "$KEYS_DIR/$CERT_FILENAME"

openssl x509 -in "$KEYS_DIR/$CERT_FILENAME" -outform DER -out "$SERVER_CERT_OUTPUT"
openssl x509 -in "$KEYS_DIR/$CERT_FILENAME" -outform DER -out "$DEVICE_CERT_OUTPUT"
cp "$KEYS_DIR/$CERT_FILENAME" "$REAL_DEVICE_CERT_OUTPUT"
