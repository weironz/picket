#!/usr/bin/env sh
set -eu

CA_DIR="/etc/ssh/picket-ca"
CA_FILE="${CA_DIR}/picket_user_ca.pub"
SSHD_CONF="/etc/ssh/sshd_config"

mkdir -p "${CA_DIR}"
touch "${CA_FILE}"
chmod 644 "${CA_FILE}"

# Ensure both password auth (for Vault autofill tests) and TrustedUserCAKeys (for SSH CA tests) are enabled.
if ! grep -q "^TrustedUserCAKeys " "${SSHD_CONF}"; then
    printf "\n# Picket Zero-Trust SSH User CA\nTrustedUserCAKeys %s\n" "${CA_FILE}" >> "${SSHD_CONF}"
fi
sed -i 's/^#*PasswordAuthentication .*/PasswordAuthentication yes/' "${SSHD_CONF}"
sed -i 's/^#*PubkeyAuthentication .*/PubkeyAuthentication yes/' "${SSHD_CONF}"
sed -i 's/^#*LogLevel .*/LogLevel VERBOSE/' "${SSHD_CONF}"
