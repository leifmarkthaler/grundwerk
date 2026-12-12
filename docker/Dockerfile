# Grundwerk with its own redis-server - and, for the isolation tests, two OS users: grundwerk (the
# service) and gleitzeit (a client in the group allowed to use the API socket).
FROM python:3.11-slim-trixie
RUN apt-get update && apt-get install -y --no-install-recommends redis-server \
    && rm -rf /var/lib/apt/lists/*
RUN groupadd -g 1500 grundwerk-clients \
    && useradd -u 1001 -m -G grundwerk-clients grundwerk \
    && useradd -u 1002 -m -G grundwerk-clients gleitzeit \
    && install -d -o grundwerk -g grundwerk -m 0700 /var/lib/grundwerk \
    && install -d -o grundwerk -g grundwerk-clients -m 0750 /run/grundwerk \
    && install -d -o gleitzeit -g gleitzeit -m 0700 /var/lib/gleitzeit
COPY . /src
RUN pip install --no-cache-dir "/src[server]" && rm -rf /src
COPY docker/isolation_check.py docker/native_profile.sh docker/app.json /opt/
