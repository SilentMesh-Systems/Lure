# SilentMesh Lure in a container: `docker run --rm ghcr.io/silentmesh-systems/lure --help`
# Lure has no dependencies beyond the Python standard library, so one slim stage is enough.
FROM python:3.13-slim

LABEL org.opencontainers.image.title="SilentMesh Lure" \
      org.opencontainers.image.description="Planted credentials that give the attacker away. Alert on use, not on open." \
      org.opencontainers.image.source="https://github.com/SilentMesh-Systems/Lure" \
      org.opencontainers.image.url="https://www.silentmesh.me/lure/" \
      org.opencontainers.image.vendor="SilentMesh Systems Private Limited" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

COPY . /src
RUN pip install /src && rm -rf /src \
 && useradd --create-home --uid 10001 --shell /usr/sbin/nologin lure \
 && mkdir -p /data && chown lure:lure /data

# Baits, the manifest and alerts.jsonl live here: mount a volume to keep them.
WORKDIR /data
VOLUME ["/data"]
USER lure

# Listener ports written into the baits: http, rdp, openvpn (use high host ports with -p if you prefer).
EXPOSE 8080 3389 1194
ENTRYPOINT ["lure"]
CMD ["--help"]
