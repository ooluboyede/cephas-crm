"""Controlled TLS protocol candidate. No externally enabled caller or DNS client."""
import http.client
import ipaddress
import re
import socket
import ssl
from urllib.parse import urlsplit
from broker import Denied
from integration_boundary import approved_destination, need

MAX_RESPONSE=4096


def connection_plan(url,configured_url,addresses,approved_addresses,enabled=False):
    # Resolve once in future trusted resolver, validate *all* answers; no
    # hostname is passed to numeric socket connect. No automatic fallback.
    addresses=approved_destination(url,configured_url,addresses,approved_addresses,enabled)
    parsed=urlsplit(url)
    need(re.fullmatch(r"/[A-Za-z0-9_./-]{0,255}",parsed.path or "/"))
    need(".." not in parsed.path.split("/"))
    addr=ipaddress.ip_address(addresses[0])
    family=socket.AF_INET if addr.version==4 else socket.AF_INET6
    endpoint=(str(addr),443) if addr.version==4 else (str(addr),443,0,0)
    return parsed.hostname,parsed.path or "/",family,endpoint


def tls_exchange(connected,host,path,body,context):
    """Own and close an already-connected socket; trusted transport setup only.

    The production network route is not enabled. Controlled tests use local
    socket pairs to execute real TLS handshakes with ephemeral test certificates.
    """
    try:
        need(type(host) is str and re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+",host))
        need(type(path) is str and re.fullmatch(r"/[A-Za-z0-9_./-]{0,255}",path))
        need(type(body) is bytes and 0<len(body)<=1024)
        need(isinstance(context,ssl.SSLContext) and context.verify_mode==ssl.CERT_REQUIRED
             and context.check_hostname and context.minimum_version>=ssl.TLSVersion.TLSv1_2)
        connected.settimeout(3)
        with context.wrap_socket(connected,server_hostname=host) as tls:
            head=(f"POST {path} HTTP/1.1\r\nHost: {host}\r\n"
                  "Content-Type: application/json\r\nConnection: close\r\n"
                  f"Content-Length: {len(body)}\r\n\r\n").encode("ascii")
            tls.sendall(head+body)
            response=http.client.HTTPResponse(tls)
            try:
                response.begin()
                # No redirects, no transfer coding/compression, no proxy
                # negotiation, no follow-up requests, no credentials in headers.
                need(response.status==200)
                need(response.headers.get_all("Transfer-Encoding") is None)
                need(response.headers.get_all("Content-Encoding") is None)
                lengths=response.headers.get_all("Content-Length")
                need(lengths is not None and len(lengths)==1
                     and re.fullmatch(r"[0-9]{1,4}",lengths[0]))
                size=int(lengths[0])
                need(0<=size<=MAX_RESPONSE)
                data=response.read(size)
                need(len(data)==size)
                return data
            finally:
                response.close()
    except Exception:
        raise Denied("transport denied") from None
    finally:
        connected.close()


def post_disabled(*args,**kwargs):
    """Production endpoint intentionally unavailable pending network qualification."""
    raise Denied("external transport disabled")
