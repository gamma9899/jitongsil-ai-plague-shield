FROM alpine:3.20

RUN apk add --no-cache \
    samba \
    samba-common-tools \
    python3 \
    bash \
    tzdata

ENV TZ=Asia/Seoul

WORKDIR /opt/nas

COPY smb.conf /etc/samba/smb.conf
COPY init_nas.py /opt/nas/init_nas.py
COPY entrypoint.sh /opt/nas/entrypoint.sh

RUN chmod +x /opt/nas/entrypoint.sh && mkdir -p /share /var/log/samba /run/samba

EXPOSE 445

HEALTHCHECK --interval=10s --timeout=5s --retries=5 \
    CMD smbclient -L 127.0.0.1 -U "${NAS_ADMIN_USER:-admin}%${NAS_ADMIN_PASS:-1234}" >/dev/null 2>&1 || exit 1

ENTRYPOINT ["/opt/nas/entrypoint.sh"]
