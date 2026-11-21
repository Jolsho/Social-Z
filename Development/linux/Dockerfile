FROM debian:13-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential cmake ninja-build git ca-certificates pkg-config perl libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
