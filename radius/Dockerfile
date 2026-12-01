FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    freeradius freeradius-rest freeradius-utils python3 ca-certificates openssl \
    && rm -rf /var/lib/apt/lists/* \
    && groupmod --gid 10001 freerad && usermod --uid 10001 --gid 10001 freerad
COPY radius/configure.py radius/verify_certificate.py /opt/dgp-radius/
USER 10001:10001
EXPOSE 1812/udp
ENTRYPOINT ["python3", "/opt/dgp-radius/configure.py"]
CMD ["/data/radius.toml"]
