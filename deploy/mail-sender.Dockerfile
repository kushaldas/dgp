FROM python:3.15-slim-trixie
WORKDIR /app
COPY client/dgp_client.py client/dgp_mail_sender.py ./
RUN groupadd --gid 10001 dgp && useradd --uid 10001 --gid dgp --no-create-home dgp
USER 10001:10001
ENTRYPOINT ["python", "/app/dgp_mail_sender.py"]
CMD ["--config", "/etc/dgp/mail-sender.toml"]
