FROM python:3.12-alpine

RUN apk add --no-cache \
      wireguard-tools \
      wireguard-go \
      iptables \
      iptables-legacy \
      iproute2 \
      libqrencode-tools \
 && mkdir -p /app /data

WORKDIR /app
COPY app/ /app/

ENV PYTHONUNBUFFERED=1 \
    DATA_DIR=/data \
    UI_PORT=8080

EXPOSE 8080/tcp
EXPOSE 51820/udp
VOLUME ["/data"]

ENTRYPOINT ["python3", "-u", "/app/server.py"]
