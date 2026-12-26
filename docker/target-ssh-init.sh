#!/usr/bin/env sh
set -eu

CA_DIR="/etc/ssh/picket-ca"
CA_FILE="${CA_DIR}/picket_user_ca.pub"

mkdir -p "${CA_DIR}"
touch "${CA_FILE}"
chown "${PUID:-1000}:${PGID:-1000}" "${CA_FILE}" 2>/dev/null || true
chmod 666 "${CA_FILE}"

# linuxserver/openssh-server runs sshd with `-f /config/sshd/sshd_config`.
for conf in /config/sshd/sshd_config /etc/ssh/sshd_config; do
    if [ -f "${conf}" ]; then
        if ! grep -q "^TrustedUserCAKeys " "${conf}"; then
            printf "\n# Picket Zero-Trust SSH User CA\nTrustedUserCAKeys %s\n" "${CA_FILE}" >> "${conf}"
        fi
        sed -i 's/^#*PasswordAuthentication .*/PasswordAuthentication yes/' "${conf}"
        sed -i 's/^#*PubkeyAuthentication .*/PubkeyAuthentication yes/' "${conf}"
        sed -i 's/^#*LogLevel .*/LogLevel VERBOSE/' "${conf}"
    fi
done
