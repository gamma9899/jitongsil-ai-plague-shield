#!/usr/bin/env bash
set -euo pipefail

ADMIN_USER="${NAS_ADMIN_USER:-admin}"
ADMIN_PASS="${NAS_ADMIN_PASS:-1234}"
RO_USER="${NAS_RO_USER:-vault_ro}"
RO_PASS="${NAS_RO_PASS:-VaultReadOnly!2026}"

# Create sandbox users if missing
if ! id "${ADMIN_USER}" >/dev/null 2>&1; then
    adduser -D -H -s /sbin/nologin "${ADMIN_USER}"
fi
if ! id "${RO_USER}" >/dev/null 2>&1; then
    adduser -D -H -s /sbin/nologin "${RO_USER}"
fi

# Register Samba accounts (intentionally weak admin/1234 for Phase 4 Red/Blue test)
printf "%s\n%s\n" "${ADMIN_PASS}" "${ADMIN_PASS}" | smbpasswd -s -a "${ADMIN_USER}" >/dev/null
smbpasswd -e "${ADMIN_USER}" >/dev/null

printf "%s\n%s\n" "${RO_PASS}" "${RO_PASS}" | smbpasswd -s -a "${RO_USER}" >/dev/null
smbpasswd -e "${RO_USER}" >/dev/null

# Generate SME dummy business folders & cold files
python3 /opt/nas/init_nas.py

chown -R "${ADMIN_USER}:${ADMIN_USER}" /share
chmod -R u+rwX,g+rX,o+rX /share

echo "[victim-nas] Starting Samba (smbd) on sme-sandbox-net (admin RW, vault_ro RO)..."
exec smbd --foreground --no-process-group --debug-stdout
