#!/bin/sh
set -eu
mkdir -p deploy/docker/tls
umask 077
openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 30 \
  -keyout deploy/docker/tls/server.key -out deploy/docker/tls/server.crt \
  -subj '/CN=localhost' \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1'
echo 'Local development certificate written to deploy/docker/tls/'
