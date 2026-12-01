"""One durable-queue mail worker, requiring verified SMTP TLS before delivery."""

import argparse
from email.message import EmailMessage
import json
import os
from pathlib import Path
import smtplib
import ssl
import sys
import time
import tomllib
from urllib.parse import urlsplit

from dgp_client import ApiError, Client


class Sender:
    """Claim one message, send it over TLS, and acknowledge only its current lease."""

    def __init__(self, config):
        self.config = config
        token = Path(os.path.expandvars(config['token_path'])).read_text().strip()
        self.client = Client(config['uri'], config.get('ca_path'), token)
        self.relay = urlsplit(config['mail_relay'])
        if self.relay.scheme not in ('smtp', 'smtps') or not self.relay.hostname or self.relay.username or self.relay.password or self.relay.query or self.relay.fragment or self.relay.path not in ('', '/'):
            raise ApiError('mail_relay must be an smtp:// or smtps:// server without credentials or a path.')
        self.context = ssl.create_default_context(cafile=config.get('smtp_ca_path'))

    def deliver(self, item):
        """SMTP authentication and message data are sent only after verified TLS."""
        payload = item['message']
        message = EmailMessage()
        message['From'] = self.config['mail_from_address']
        message['To'] = payload['to']
        message['Subject'] = self.config.get('instance_display_name', 'DGP') + ': ' + payload['subject']
        if self.config.get('mail_reply_to_address'):
            message['Reply-To'] = self.config['mail_reply_to_address']
        # A stable Message-ID helps downstream mail systems recognize an at-least-once retry.
        message['Message-ID'] = '<' + item['message_id'] + '@' + urlsplit(self.config['uri']).hostname + '>'
        message.set_content(payload['body'])
        timeout = min(max(self.config.get('mail_connect_timeout_seconds', 15), 1), 60)
        if self.relay.scheme == 'smtps':
            connection = smtplib.SMTP_SSL(self.relay.hostname, self.relay.port or 465, timeout=timeout, context=self.context)
        else:
            connection = smtplib.SMTP(self.relay.hostname, self.relay.port or 587, timeout=timeout)
        with connection:
            connection.ehlo()
            if self.relay.scheme == 'smtp':
                connection.starttls(context=self.context)
                connection.ehlo()
            if self.config.get('mail_username'):
                secret = Path(os.path.expandvars(self.config['mail_password_path'])).read_text().strip() if self.config.get('mail_password_path') else self.config.get('mail_password', '')
                connection.login(self.config['mail_username'], secret)
            connection.send_message(message)

    def once(self):
        """Return False for an empty queue, keeping all failure logs free of mail and tokens."""
        item = self.client.request('POST', '/api/v1/message-queue/claim')
        if item is None:
            return False
        endpoint = '/api/v1/message-queue/' + item['message_id']
        try:
            self.deliver(item)
        except (OSError, smtplib.SMTPException, ValueError):
            self.client.request('POST', endpoint + '/retry', {'lease': item['lease']})
            print(json.dumps({'event': 'mail.delivery_failed', 'message_id': item['message_id']}), file=sys.stderr)
            return True
        self.client.request('POST', endpoint + '/ack', {'lease': item['lease']})
        print(json.dumps({'event': 'mail.delivered', 'message_id': item['message_id']}))
        return True


def main():
    """Run exactly one worker per deployment; leases make crash recovery explicit."""
    parser = argparse.ArgumentParser(description='DGP verified-TLS outgoing mail sender')
    parser.add_argument('--config', default='/etc/dgp/mail-sender.toml')
    parser.add_argument('--once', action='store_true')
    args = parser.parse_args()
    with open(args.config, 'rb') as stream:
        config = tomllib.load(stream)
    sender = Sender(config)
    while True:
        try:
            found = sender.once()
        except ApiError:
            print(json.dumps({'event': 'mail.queue_unavailable'}), file=sys.stderr)
            if args.once:
                return 1
            found = False
        if args.once:
            return 0
        if not found:
            time.sleep(max(config.get('poll_seconds', 5), 1))


if __name__ == '__main__':
    sys.exit(main())
