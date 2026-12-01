# Native OS tests run in a VM wholly contained by this disposable Linux runner.
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends qemu-system-x86 qemu-utils curl ca-certificates xz-utils openssh-client xorriso python3 && rm -rf /var/lib/apt/lists/*
COPY tests/freebsd/ /runner/
WORKDIR /vm
ENTRYPOINT ["python3", "/runner/run.py"]
COPY client/ /source/client/
COPY unix/ /source/unix/
COPY pyproject.toml uv.lock /source/
COPY tests/freebsd/ /source/tests/freebsd/
COPY tests/unix-distros/pam_probe.c /source/tests/unix-distros/pam_probe.c
