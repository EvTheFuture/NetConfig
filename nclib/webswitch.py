"""What switches with a web page have in common: the requests to it."""

import http.client
import http.cookiejar
import socket
import ssl
import time
import urllib.error
import urllib.request

from .model import SwitchError
from .patience import patiently
from .routes import ANSWER_S, split_address

TIMEOUT_S = 20

# Between the beginning and the last byte of requests that go together
HOLD_S = 0.3


class HttpError(SwitchError):
    """An answer with an HTTP error, and what the switch said in it."""

    def __init__(self, path, code, raw):
        super().__init__(f"{path}: HTTP {code}")
        self.code = code
        self.raw = raw


class NoAnswer(SwitchError):
    """Nothing came back, or nothing that can be read."""


class QuickSocket(socket.socket):
    """A socket that tells at once what has arrived.

    A small web server waits for that before it sends the next few kB, and the
    system would rather wait a little, to tell it together with something else.
    """

    def recv_into(self, *args):
        """Receive, and do not wait with the answer."""
        # The system forgets it again, so it is set each time. Only Linux has it
        if hasattr(socket, "TCP_QUICKACK"):
            self.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)

        return super().recv_into(*args)


class QuickConnection(http.client.HTTPConnection):
    """A connection that does not make a small web server wait."""

    # What is not sent yet, None when everything goes out at once
    held = None

    def connect(self):
        """Connect with a socket of the other kind."""
        super().connect()
        timeout = self.sock.gettimeout()
        self.sock = QuickSocket(fileno=self.sock.detach())
        self.sock.settimeout(timeout)

    def request(self, *args, **options):
        """Send the headers and the form in one piece, like a browser.

        A switch that finds no form after the headers can sleep for a second
        before it looks again.
        """
        self.held = []

        try:
            super().request(*args, **options)
            whole = b"".join(self.held)
        finally:
            self.held = None

        self.send(whole)

    def send(self, data):
        """Send, or keep it until the request is complete."""
        if self.held is None:
            super().send(data)
        else:
            self.held.append(data)


class QuickHandler(urllib.request.HTTPHandler):
    """Requests over such connections."""

    def http_open(self, req):
        """Open a request."""
        return self.do_open(QuickConnection, req)


def through_tunnel(tunnel, context):
    """Return the handlers that open every address through a tunnel.

    The requests, and the certificate that is expected, stay those of the
    address of the switch.
    """
    def connect(self):
        self.sock = socket.create_connection(("127.0.0.1", tunnel.port), self.timeout)

    def connect_tls(self):
        connect(self)
        self.sock = context.wrap_socket(self.sock, server_hostname=self.host)

    plain = type("Plain", (QuickConnection,), {"connect": connect})
    tls = type("Tls", (http.client.HTTPSConnection,), {"connect": connect_tls})

    class Http(urllib.request.HTTPHandler):
        """HTTP through the tunnel."""

        def http_open(self, req):
            """Open a request."""
            return self.do_open(plain, req)

    class Https(urllib.request.HTTPSHandler):
        """HTTPS through the tunnel."""

        def https_open(self, req):
            """Open a request."""
            return self.do_open(tls, req)

    return [Http(), Https()]


class WebSwitch:
    """One switch that is asked and changed through its web page."""

    # Called while an answer is waited for, it may raise to stop that; and
    # what is being asked for, to be shown
    tick = None
    doing = ""

    # No request takes longer than this, when it is set
    limit_s = None

    @staticmethod
    def PORT(switch):
        """Return the port of the web page."""
        return 443 if switch.options.get("https") == "yes" else 80

    def __init__(self, switch):
        self.switch = switch
        self.user = switch.options.get("user") or "admin"
        self.https = switch.options.get("https") == "yes"
        self.base = f"{'https' if self.https else 'http'}://{switch.address}"
        self.cookies = http.cookiejar.CookieJar()
        handlers = [urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(self.cookies)]

        context = ssl.create_default_context() if self.https else None

        if self.https:
            if switch.options.get("insecure") == "yes":
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE

            if not switch.through:
                handlers.append(urllib.request.HTTPSHandler(context=context))

        if switch.through:
            handlers += through_tunnel(switch.through, context)
        else:
            handlers.append(QuickHandler())

        self.context = context
        self.opener = urllib.request.build_opener(*handlers)

        # How long each request took, a line for each
        self.times = []

    def probe(self, wait):
        """Look if a web page answers at all."""
        if not self.switch.through:
            try:
                socket.create_connection(split_address(self.switch.address, self.PORT(self.switch)), wait).close()
            except OSError as error:
                raise SwitchError(f"no answer: {error}") from error

        try:
            self.fetch("/", timeout=wait + ANSWER_S)
        except HttpError:
            pass
        except SwitchError as error:
            # A certificate that does not hold is an answer too
            if not isinstance(getattr(error.__cause__, "reason", None), ssl.SSLCertVerificationError):
                raise

    def headers(self, path, body):
        """Return the headers of a request."""
        return {}

    def fetch(self, path, body=None, timeout=TIMEOUT_S, kind=""):
        """Send one request and return the raw answer.

        BODY is bytes. KIND tells what it is, when that is not as usual.
        """
        if self.switch.through:
            self.switch.through.ensure()

        headers = self.headers(path, body)

        if kind:
            headers["Content-Type"] = kind

        request = urllib.request.Request(self.base + path, data=body, headers=headers)
        timeout = min(timeout, self.limit_s or timeout)

        start = time.monotonic()

        def answer():
            with self.opener.open(request, timeout=timeout) as reply:
                first = time.monotonic() - start
                raw = reply.read()

            # Without a length the end is only known when the switch hangs up
            length = "with" if reply.headers.get("Content-Length") else "without"
            self.times.append(f"{time.monotonic() - start:7.2f} s, the first byte after {first:6.2f} s, {len(raw):7} bytes, {length} a length  {request.get_method()} {path}")
            return raw

        try:
            return patiently(answer, timeout, self.tick)
        except urllib.error.HTTPError as error:
            try:
                raw = error.read()
            except OSError:
                raw = b""

            raise HttpError(path, error.code, raw) from error
        except (OSError, http.client.HTTPException) as error:
            what = f" for {self.doing}" if self.doing else ""
            raise NoAnswer(f"no answer{what}: {getattr(error, 'reason', error)}") from error

    def at_once(self, requests, wait=TIMEOUT_S):
        """Send requests, (path, body), so that they arrive together.

        WAIT is for all the answers together. Returns them, None for a lost
        one.
        """
        return patiently(lambda: self.send_together(requests, wait), 2 * TIMEOUT_S + wait, self.tick)

    def send_together(self, requests, wait):
        """Send requests, (path, body), so that they arrive together.

        Each one has its own connection and all but its last byte is sent
        first. So the switch has all of them before the first one counts,
        also when that one cuts it off.
        """
        host, port = split_address(self.switch.address, self.PORT(self.switch))
        place = (host, port)

        if self.switch.through:
            self.switch.through.ensure()
            place = ("127.0.0.1", self.switch.through.port)

        cookies = "; ".join(f"{cookie.name}={cookie.value}" for cookie in self.cookies)
        sockets = []
        last = []
        answers = []

        try:
            for path, body in requests:
                one = socket.create_connection(place, TIMEOUT_S)
                sockets.append(one)
                one.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

                if self.context:
                    sockets[-1] = one = self.context.wrap_socket(one, server_hostname=host)

                headers = {"Host": self.switch.address, "Connection": "close", **self.headers(path, body)}
                headers.update({"Cookie": cookies} if cookies else {})
                headers.update({"Content-Length": str(len(body))} if body is not None else {})
                lines = [f"{'GET' if body is None else 'POST'} {path} HTTP/1.1", *(f"{name}: {value}" for name, value in headers.items()), "", ""]
                whole = "\r\n".join(lines).encode("latin-1") + (body or b"")
                one.sendall(whole[:-1])
                last.append(whole[-1:])

            # What was sent until now has to be there
            time.sleep(HOLD_S)

            for one, byte in zip(sockets, last):
                one.sendall(byte)

            end = time.monotonic() + wait

            for one in sockets:
                try:
                    one.settimeout(max(0.1, end - time.monotonic()))
                    reply = http.client.HTTPResponse(one)
                    reply.begin()
                    answers.append(reply.read())
                except (OSError, http.client.HTTPException):
                    answers.append(None)
        except OSError as error:
            raise NoAnswer(f"no answer: {error}") from error
        finally:
            for one in sockets:
                one.close()

        return answers
