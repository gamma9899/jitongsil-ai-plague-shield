FROM alpine:3.20

RUN apk add --no-cache \
    restic \
    iptables \
    ip6tables \
    samba-client \
    python3 \
    bash \
    iputils \
    netcat-openbsd \
    tzdata

ENV TZ=Asia/Seoul

WORKDIR /opt/vault

COPY entrypoint.sh /opt/vault/entrypoint.sh
COPY pull_backup.py /opt/vault/pull_backup.py
RUN chmod +x /opt/vault/entrypoint.sh && mkdir -p /vault/restic-repo /vault/staging

HEALTHCHECK --interval=15s --timeout=5s --retries=5 \
    CMD restic -r "${RESTIC_REPOSITORY:-/vault/restic-repo}" snapshots >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/opt/vault/entrypoint.sh"]
