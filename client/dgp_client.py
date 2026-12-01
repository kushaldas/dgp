"""DGP's standard-library HTTPS client, shared by the CLI and Python integrations."""

import http.cookiejar
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request


class ApiError(Exception):
    """A sanitized server or transport failure with an optional HTTP status."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never carry a directory bearer credential through an HTTP redirect."""

    def redirect_request(self, request, fp, code, message, headers, new_url):
        raise ApiError('The directory unexpectedly redirected the request.', code)


class Client:
    """A verified-HTTPS directory client with a per-client authentication cookie jar."""

    def __init__(self, uri, ca_path=None, token=None, timeout=30):
        parsed = urllib.parse.urlsplit(uri)
        if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.path not in ('', '/') or parsed.query or parsed.fragment:
            raise ApiError('The server URI must be an HTTPS origin.')
        self.uri = uri.rstrip('/')
        self.token = token
        self.timeout = timeout
        context = ssl.create_default_context(cafile=ca_path)
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context), NoRedirect(),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        )

    def request(self, method, path, data=None, edit_token=None):
        """Send JSON or an explicit binary upload to this origin, retaining cookies."""
        if not path.startswith('/') or path.startswith('//') or '\\' in path:
            raise ApiError('API paths must be relative to the configured server.')
        headers = {'Accept': 'application/json', 'Content-Type': 'application/json'}
        if self.token:
            headers['Authorization'] = 'Bearer ' + self.token
        if edit_token:
            headers['X-DGP-Credential-Update'] = edit_token
        if isinstance(data, bytes):
            headers['Content-Type'] = 'application/octet-stream'
            payload = data
        else:
            payload = json.dumps(data).encode() if data is not None else None
        request = urllib.request.Request(self.uri + path, data=payload, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=self.timeout) as response:
                value = response.read(2 * 1024 * 1024 + 1)
                if len(value) > 2 * 1024 * 1024:
                    raise ApiError('The response exceeded the client limit.')
                return json.loads(value) if value else None
        except urllib.error.HTTPError as error:
            try:
                detail = json.loads(error.read(4096)).get('error', 'Request rejected')
            except (ValueError, AttributeError):
                detail = 'Request rejected'
            raise ApiError(detail, error.code) from None
        except (urllib.error.URLError, TimeoutError, ssl.SSLError):
            raise ApiError('Cannot reach the directory over verified HTTPS.') from None

    def collection(self, path):
        """Traverse stable UUID pagination, honoring server-side policy limits."""
        after = None
        while True:
            separator = '&' if '?' in path else '?'
            suffix = 'limit=100' + ('&after=' + after if after else '')
            page = self.request('GET', path + separator + suffix)
            yield from page['items']
            after = page['next']
            if not after:
                return
