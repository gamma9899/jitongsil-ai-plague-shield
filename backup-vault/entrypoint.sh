#!/usr/bin/env bash
set -euo pipefail

export RESTIC_REPOSITORY="${RESTIC_REPOSITORY:-/vault/restic-repo}"
export RESTIC_PASSWORD="${RESTIC_PASSWORD:-sme-vault-sandbox-pass-change-me}"

apply_inbound_lockdown() {
    echo "[backup-vault] Applying 100% inbound DROP firewall rules (Pull-Only Vault)..."
    if iptables -F INPUT 2>/dev/null; then
        iptables -P INPUT DROP
        iptables -P FORWARD DROP
        iptables -P OUTPUT ACCEPT
        iptables -A INPUT -i lo -j ACCEPT
        iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        echo "[backup-vault] IPv4 inbound firewall active: INPUT=DROP (ESTABLISHED,RELATED allowed for Pull)."
        iptables -L INPUT -n -v
    else
        echo "[backup-vault] ERROR: Failed to apply iptables INPUT DROP rules (NET_ADMIN required)." >&2
        exit 1
    fi

    if ip6tables -F INPUT 2>/dev/null; then
        ip6tables -P INPUT DROP
        ip6tables -P FORWARD DROP
        ip6tables -A INPUT -i lo -j ACCEPT
        ip6tables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        echo "[backup-vault] IPv6 inbound firewall active: INPUT=DROP."
    else
        echo "[backup-vault] IPv6 iptables unavailable in kernel (IPv4 lockdown remains enforced)."
    fi
}

init_restic_repo() {
    mkdir -p "${RESTIC_REPOSITORY}" /vault/staging
    if restic -r "${RESTIC_REPOSITORY}" snapshots >/dev/null 2>&1; then
        echo "[backup-vault] Existing Restic repository verified at ${RESTIC_REPOSITORY}."
    else
        echo "[backup-vault] Initializing new Restic repository at ${RESTIC_REPOSITORY}..."
        restic -r "${RESTIC_REPOSITORY}" init
        echo "[backup-vault] Restic repository initialized successfully."
    fi
}

apply_inbound_lockdown
init_restic_repo

echo "[backup-vault] Ready (invisible to LAN inbound traffic; Pull-only Restic vault online)."
trap 'echo "[backup-vault] Shutting down..."; exit 0' TERM INT
while true; do
    sleep 30 &
    wait $!
done
