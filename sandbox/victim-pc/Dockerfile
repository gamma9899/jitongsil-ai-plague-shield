FROM alpine:3.20

RUN apk add --no-cache \
    python3 \
    py3-pip \
    py3-psutil \
    gcc \
    musl-dev \
    python3-dev \
    linux-headers \
    samba-client \
    iputils \
    iptables \
    netcat-openbsd \
    procps \
    bash \
    tzdata \
    && pip3 install --no-cache-dir --break-system-packages watchdog pydantic

ENV TZ=Asia/Seoul

WORKDIR /app

CMD ["bash", "-c", "echo '[victim-pc] Ready on sme-sandbox-net (mock_ransomware.py + endpoint-daemon + iptables ready)'; tail -f /dev/null"]
