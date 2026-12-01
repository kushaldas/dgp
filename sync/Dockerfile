FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-ldap ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY client/dgp_client.py sync/dgp_sync.py /opt/dgp-sync/
USER 10001:10001
ENTRYPOINT ["python3", "/opt/dgp-sync/dgp_sync.py"]
CMD ["/data/sync.toml"]
