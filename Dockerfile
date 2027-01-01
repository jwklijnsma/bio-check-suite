# syntax=docker/dockerfile:1
#
# BIO Check Suite: the web GUI, the code scanner and the cluster checks.
#
#   docker run -d -p 127.0.0.1:8080:8080 -v bio-data:/data ghcr.io/jwklijnsma/bio-check-suite
#   docker exec CONTAINER cat /data/web-token
#
#   One scan, without the GUI:
#   docker run --rm -v "$PWD:/work" -w /work --user "$(id -u):0" ghcr.io/jwklijnsma/bio-check-suite scan . -o plan.md

ARG PYTHON_VERSION=3.13

FROM python:${PYTHON_VERSION}-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
WORKDIR /src
COPY pyproject.toml README.md LICENSE *_check.py ./
COPY biosuite ./biosuite
RUN /opt/venv/bin/pip install . && /opt/venv/bin/bio-suite --version

FROM python:${PYTHON_VERSION}-slim
ARG VERSION=0.2.0
ARG REVISION=unknown
LABEL org.opencontainers.image.title="bio-check-suite" \
      org.opencontainers.image.description="BIO2 baseline checks for code, clusters and hosts, with a plan.md to fix the findings" \
      org.opencontainers.image.source="https://github.com/jwklijnsma/bio-check-suite" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

# git: to scan a repository by its URL
# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends git tini ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 1000 --gid 0 --home-dir /tmp --no-create-home --shell /usr/sbin/nologin bio \
 && mkdir /data && chown 1000:0 /data && chmod 0770 /data

COPY --from=build /opt/venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH HOME=/tmp PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    BIO_SUITE_VERSION=${VERSION} BIO_DATA_DIR=/data

# a number, so Kubernetes can check runAsNonRoot; group 0, so the random UID of OpenShift can write
USER 1000:0
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4)"]
STOPSIGNAL SIGINT
ENTRYPOINT ["tini", "--", "bio-suite"]
CMD ["serve", "--bind", "0.0.0.0", "--port", "8080"]
