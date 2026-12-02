"""HTTP/1.x requests and responses, parsed and packed the way dpkt 1.9.8 does.

``Request`` and ``Response`` are :class:`octetrail.Packet` subclasses, as in
dpkt. Headers and bodies are read in Rust and follow dpkt's line reading,
whitespace and length rules. There is no stream reassembly and no application
dispatch.
"""

import sys
from collections import OrderedDict
from io import BytesIO

from . import _native
from .errors import NeedData, UnpackError
from .packet import Packet


def _parse(function, *args):
    try:
        return function(*args)
    except _native.TruncatedError as error:
        raise NeedData(str(error)) from None
    except _native.HttpFormatError as error:
        raise UnpackError(str(error)) from None
    except _native.HttpOverflowError as error:
        raise LengthOverflowError(str(error)) from None


def _buffer(buf):
    # dpkt reads through BytesIO, which takes any bytes-like object and
    # rejects the rest with its own TypeError.
    return buf if type(buf) is bytes else BytesIO(buf).getvalue()


def parse_headers(f):
    """Return the dict of headers read from the file object `f`."""
    start = f.tell()
    headers, used = _parse(_native._http_parse_headers, _buffer(f.read()))
    f.seek(start + used)
    return headers


class HeaderValueError(UnpackError, ValueError):
    """A Content-Length that is not a plain decimal number."""


class HeaderTypeError(UnpackError, TypeError):
    """A repeated Content-Length header; dpkt raises TypeError."""


class HeaderAttributeError(UnpackError, AttributeError):
    """A repeated Transfer-Encoding header; dpkt raises AttributeError."""


class LengthOverflowError(UnpackError, OverflowError):
    """A Content-Length or chunk size outside Py_ssize_t; dpkt raises OverflowError."""


def parse_body(f, headers):
    """Return the body read from the file object `f`, given the header dict."""
    start = f.tell()
    raw = _buffer(f.read())
    body, used = _body(raw, 0, headers)
    f.seek(start + used)
    return body


def _body(raw, off, headers):
    """The body that starts at `off` in the bytes `raw`, and the offset after it."""
    try:
        chunked = headers.get("transfer-encoding", "").lower() == "chunked"
    except AttributeError as error:
        raise HeaderAttributeError(*error.args) from None
    if chunked:
        body, used = _parse(_native._http_parse_chunked, raw[off:] if off else raw)
        return body, off + used
    if "content-length" in headers:
        value = headers["content-length"]
        if not isinstance(value, str):
            raise HeaderTypeError("duplicate Content-Length headers")
        text = value.strip(" \t\r\n\x0b\x0c")
        # Digits only: int() would also accept signs, underscores and non-ASCII digits.
        if not (text.isascii() and text.isdigit()):
            raise HeaderValueError("invalid Content-Length: %r" % value)
        n = int(text)
        if n > sys.maxsize:
            raise LengthOverflowError("cannot fit 'int' into an index-sized integer")
        end = off + n
        if end > len(raw):
            raise NeedData("short body (missing %d bytes)" % (end - len(raw)))
        return raw[off:end], end
    if "content-type" in headers:
        return raw[off:], len(raw)
    return b"", off


class Message(Packet):
    """HTTP headers and body, the base of Request and Response.

    As in dpkt, ``headers`` is an ordered dict of lower-cased names, a name
    that repeats holds a list, and ``data`` is whatever follows the body.
    """

    __hdr_defaults__ = {}
    headers = None
    body = None

    def __init__(self, *args, **kwargs):
        if args:
            self.unpack(args[0])
        else:
            self.headers = OrderedDict()
            self.body = b""
            self.data = b""
            for k, v in self.__hdr_defaults__.items():
                setattr(self, k, v)
            for k, v in kwargs.items():
                setattr(self, k, v)

    def unpack(self, buf, is_body_allowed=True):
        _unpack_message(self, _buffer(buf), 0, is_body_allowed)

    def pack_hdr(self):
        return "".join(["%s: %s\r\n" % t for t in self.headers.items()])

    def __len__(self):
        return len(str(self))

    def __str__(self):
        return "%s\r\n%s" % (self.pack_hdr(), self.body.decode("utf8", "ignore"))

    def __bytes__(self):
        return self.pack_hdr().encode("ascii", "ignore") + b"\r\n" + (self.body or b"")


def _unpack_message(message, raw, start, is_body_allowed):
    """Set the headers, body and data of `message` from `raw`, read from `start`."""
    message.headers, used = _parse(_native._http_parse_headers, raw, start)
    if is_body_allowed:
        message.body, used = _body(raw, used, message.headers)
    else:
        message.body = b""
    message.data = raw[used:]


def _line(buf):
    """The first line, with its line feed, as BytesIO.readline reads it, and its end."""
    end = buf.find(b"\n") + 1 or len(buf)
    return buf[:end], end


class Request(Message):
    """An HTTP request: method, uri, version, headers, body and data.

    As in dpkt, a subclass can set its own ``__methods`` and ``__proto`` under
    the class name ``Request``, as SIP does.
    """

    __hdr_defaults__ = {
        "method": "GET",
        "uri": "/",
        "version": "1.0",
    }
    __methods = dict.fromkeys(
        (
            "GET",
            "PUT",
            "ICY",
            "COPY",
            "HEAD",
            "LOCK",
            "MOVE",
            "POLL",
            "POST",
            "BCOPY",
            "BMOVE",
            "MKCOL",
            "TRACE",
            "LABEL",
            "MERGE",
            "DELETE",
            "SEARCH",
            "UNLOCK",
            "REPORT",
            "UPDATE",
            "NOTIFY",
            "BDELETE",
            "CONNECT",
            "OPTIONS",
            "CHECKIN",
            "PROPFIND",
            "CHECKOUT",
            "CCM_POST",
            "SUBSCRIBE",
            "PROPPATCH",
            "BPROPFIND",
            "BPROPPATCH",
            "UNCHECKOUT",
            "MKACTIVITY",
            "MKWORKSPACE",
            "UNSUBSCRIBE",
            "RPC_CONNECT",
            "VERSION-CONTROL",
            "BASELINE-CONTROL",
        )
    )
    __proto = "HTTP"

    def unpack(self, buf):
        raw = _buffer(buf)
        line, end = _line(raw)
        line = line.decode("ascii", "ignore")
        l_ = line.strip().split()
        if len(l_) < 2:
            raise UnpackError("invalid request: %r" % line)
        if l_[0] not in self.__methods:
            raise UnpackError("invalid http method: %r" % l_[0])
        if len(l_) == 2:
            # HTTP/0.9 does not specify a version in the request line.
            self.version = "0.9"
        else:
            if not l_[2].startswith(self.__proto):
                raise UnpackError("invalid http version: %r" % l_[2])
            self.version = l_[2][len(self.__proto) + 1 :]
        self.method = l_[0]
        self.uri = l_[1]
        _unpack_message(self, raw, end, True)

    def __str__(self):
        return "%s %s %s/%s\r\n" % (
            self.method,
            self.uri,
            self.__proto,
            self.version,
        ) + Message.__str__(self)

    def __bytes__(self):
        str_out = "%s %s %s/%s\r\n" % (self.method, self.uri, self.__proto, self.version)
        return str_out.encode("ascii", "ignore") + Message.__bytes__(self)


class Response(Message):
    """An HTTP response: version, status, reason, headers, body and data.

    As in dpkt, a subclass can set its own ``__proto`` under the class name
    ``Response``, as SIP does.
    """

    __hdr_defaults__ = {
        "version": "1.0",
        "status": "200",
        "reason": "OK",
    }
    __proto = "HTTP"

    def unpack(self, buf):
        raw = _buffer(buf)
        line, end = _line(raw)
        l_ = line.strip().decode("ascii", "ignore").split(None, 2)
        if len(l_) < 2 or not l_[0].startswith(self.__proto) or not l_[1].isdigit():
            raise UnpackError("invalid response: %r" % line)
        self.version = l_[0][len(self.__proto) + 1 :]
        self.status = l_[1]
        self.reason = l_[2] if len(l_) > 2 else ""
        # RFC 2616, section 4.3: responses to HEAD, 1xx, 204 and 304 responses
        # carry no body.
        is_body_allowed = int(self.status) >= 200 and 204 != int(self.status) != 304
        _unpack_message(self, raw, end, is_body_allowed)

    def __str__(self):
        return "%s/%s %s %s\r\n" % (
            self.__proto,
            self.version,
            self.status,
            self.reason,
        ) + Message.__str__(self)

    def __bytes__(self):
        str_out = "%s/%s %s %s\r\n" % (self.__proto, self.version, self.status, self.reason)
        return str_out.encode("ascii", "ignore") + Message.__bytes__(self)


def decode(buf):
    """Return a Response or Request for `buf`, or `buf` itself when it does not parse.

    Bytes starting with "HTTP/" are tried as a response, anything else as a
    request. This function does not iterate streams.
    """
    if not isinstance(buf, bytes):
        raise TypeError("HTTP decode requires bytes")
    try:
        return (Response if buf.startswith(b"HTTP/") else Request)(buf)
    except UnpackError:
        return buf
