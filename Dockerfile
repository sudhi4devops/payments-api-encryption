# syntax=docker/dockerfile:1.7
FROM python:3.12-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
COPY requirements.txt .
RUN pip install -r requirements.txt

FROM python:3.12-slim
LABEL org.opencontainers.image.source="https://github.com/sudhi4devops/payments-api-encryption"
ENV PATH="/opt/venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN groupadd --gid 10001 app && useradd --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app
COPY --from=build /opt/venv /opt/venv
WORKDIR /srv
COPY --chown=app:app payments ./payments
USER 10001
EXPOSE 8443
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import socket; socket.create_connection(('127.0.0.1', 8443), 2)"
# Certificates are mounted at /certs (from Vault PKI / Key Vault via the CSI driver), never baked in
CMD ["uvicorn", "payments.app:app", "--host", "0.0.0.0", "--port", "8443", \
     "--ssl-keyfile", "/certs/tls.key", "--ssl-certfile", "/certs/tls.crt", \
     "--ssl-ca-certs", "/certs/ca.crt", "--ssl-cert-reqs", "2"]
