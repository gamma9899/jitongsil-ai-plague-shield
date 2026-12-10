FROM alpine:3.20

RUN apk add --no-cache python3 tzdata

ENV TZ=Asia/Seoul

WORKDIR /opt/plc

COPY plc_server.py /opt/plc/plc_server.py

EXPOSE 502

HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
    CMD python3 -c "import socket; s=socket.create_connection(('127.0.0.1', 502), 2); s.close()" || exit 1

CMD ["python3", "-u", "/opt/plc/plc_server.py"]
