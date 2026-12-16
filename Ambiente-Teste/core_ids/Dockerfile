FROM python:3.10-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        libpcap-dev \
        tcpdump \
        iproute2 && \
    rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir \
    scapy \
    pandas

WORKDIR /app

CMD ["tail", "-f", "/dev/null"]