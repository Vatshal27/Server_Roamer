FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends nftables iproute2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/serverroamer
COPY pyproject.toml README.md ./
COPY src ./src
COPY config.example.json ./
COPY deploy/systemd ./deploy/systemd

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/opt/serverroamer/src

ENTRYPOINT ["/usr/local/bin/python", "-m", "serverroamer.blocking_docker_lab", "--in-container"]
