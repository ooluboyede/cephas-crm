"""Disposable integration policy and authenticated dispatch proof.

No external HTTP transport, distributed queue, production API or AI execution.
Trusted startup supplies keys, clock, authority, session resolver and journal.
"""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from urllib.parse import urlsplit
from broker import Denied

DOMAIN=b"CEPHAS-CRM-INTEGRATION-V1\x00"
FIELDS={"version","kind","kid","audience","deployment","epoch","tenant","bu",
        "actor","operation","nonce","issued","expires","body_sha256"}


def need(ok):
    if not ok:
        raise Denied("integration denied")


def ident(value):
    need(type(value) is str and re.fullmatch(r"[a-z0-9_]{1,64}",value))
    return value


def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")


def parse(raw,limit=4096):
    need(type(raw) is bytes and 0<len(raw)<=limit)
    obj=json.loads(raw)
    need(type(obj) is dict and canonical(obj)==raw)
    return obj


def contact_body(raw):
    obj=parse(raw,256)
    need(set(obj)=={"target"})
    return ident(obj["target"])


@dataclass(frozen=True)
class Identity:
    kind:str
    actor:str
    tenant:str
    bu:str
    key:bytes


class ReplayJournal:
    """Durable consume-before-dispatch ledger. Never auto-recreate on resume."""
    def __init__(self,path,deployment):
        self.path=Path(path)
        self.deployment=deployment

    def _db(self,mode):
        need(self.path.is_file() and not self.path.is_symlink())
        return sqlite3.connect(self.path.resolve(strict=True).as_uri()+"?mode="+mode,
                               uri=True,timeout=3,isolation_level=None)

    def initialize(self):
        fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
        with closing(self._db("rw")) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE identity(deployment TEXT PRIMARY KEY) STRICT")
            db.execute("INSERT INTO identity VALUES(?)",(self.deployment,))
            db.execute("CREATE TABLE replay(kind TEXT,kid TEXT,nonce TEXT,digest TEXT,PRIMARY KEY(kind,kid,nonce)) STRICT")
            db.commit()
        fd=os.open(self.path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def consume(self,kind,kid,nonce,digest):
        try:
            with closing(self._db("rw")) as db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
                need(db.execute("SELECT deployment FROM identity").fetchall()==[(self.deployment,)])
                # Never delete a used nonce, including a failed dispatch.
                db.execute("INSERT INTO replay VALUES(?,?,?,?)",(kind,kid,nonce,digest))
                db.commit()
        except Exception:
            raise Denied("integration denied") from None


class IntegrationBoundary:
    def __init__(self,identities,authority,gate,session_for,journal,clock):
        need(journal.deployment==authority.deployment)
        seen=set()
        for kid,i in identities.items():
            ident(kid)
            need(isinstance(i,Identity) and i.kind in ("webhook","worker"))
            need((i.tenant,i.bu)==("A","1") and i.actor in ("alice","charlie"))
            need(type(i.key) is bytes and len(i.key)==32 and i.key not in seen)
            seen.add(i.key)
        self._identities=MappingProxyType(dict(identities))
        self._authority=authority
        self._gate=gate
        self._session_for=session_for
        self._journal=journal
        self._clock=clock

    def api_create(self,session,tenant,bu,request,raw):
        # Authenticated server session required; request idempotency remains
        # atomic in the existing protected mutation transaction.
        try:
            return self._gate.create_contact(session,tenant,bu,ident(request),contact_body(raw))
        except Exception:
            raise Denied("integration denied") from None

    def dispatch(self,kind,raw,body):
        try:
            p=parse(raw,2048)
            need(set(p)=={"payload","signature"} and type(p["payload"]) is dict)
            claims=p["payload"]
            need(set(claims)==FIELDS and type(claims["version"]) is int and claims["version"]==1)
            kid=ident(claims["kid"])
            identity=self._identities.get(kid)
            need(identity is not None and kind==identity.kind==claims["kind"])
            need(claims["audience"]=="cephas-crm-"+kind)
            signature=p["signature"]
            need(type(signature) is str and re.fullmatch(r"[0-9a-f]{64}",signature))
            expected=hmac.new(identity.key,DOMAIN+canonical(claims),hashlib.sha256).hexdigest()
            need(hmac.compare_digest(signature,expected))
            need((claims["actor"],claims["tenant"],claims["bu"])==(identity.actor,identity.tenant,identity.bu))
            need(claims["deployment"]==self._authority.deployment and claims["operation"]=="create_contact")
            need(type(body) is bytes and 0<len(body)<=256)
            need(claims["body_sha256"]==hashlib.sha256(body).hexdigest())
            target=contact_body(body)
            nonce=ident(claims["nonce"])
            need(len(nonce)>=32)
            now=self._clock()
            issued,expires=claims["issued"],claims["expires"]
            need(all(type(x) is int and 0<=x<=2**53-1 for x in (now,issued,expires)))
            need(issued<=now<expires and 0<expires-issued<=60)
            head=self._authority.guard()
            need(claims["epoch"]==head.epoch)
            self._journal.consume(kind,kid,nonce,hashlib.sha256(raw).hexdigest())
            # The source's key never confers a user session. Trusted resolver
            # supplies a current session; the gate checks actual actor and MFA.
            session=self._session_for(identity.actor)
            need(issued<=self._clock()<expires)
            request=hashlib.sha256(canonical([kind,kid,nonce])).hexdigest()
            return self._gate.create_contact(session,identity.tenant,identity.bu,request,target,
                                             expected_actor=identity.actor,
                                             expected_epoch=head.epoch,
                                             admission_deadline=expires,
                                             admission_clock=self._clock)
        except Exception:
            raise Denied("integration denied") from None


def approved_destination(url,configured_url,addresses,approved_addresses,enabled=False):
    """Policy only: transport must pin the checked address and verify TLS host.

    No DNS query or actual socket here. Redirects and proxy use are forbidden
    by the proposed transport contract, not demonstrated by this predicate.
    """
    try:
        need(enabled is True and type(url) is str and url==configured_url and len(url)<=512)
        need(not any(ord(c)<=32 or ord(c)>=127 for c in url) and "\\" not in url)
        parsed=urlsplit(url)
        need(parsed.scheme=="https" and parsed.hostname and parsed.port in (None,443))
        need(not parsed.username and not parsed.password and not parsed.fragment and not parsed.query)
        host=parsed.hostname
        need(re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+",host))
        need(not host.endswith((".local",".localhost",".internal",".invalid")))
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise Denied("destination denied")
        need(type(addresses) in (tuple,list) and 0<len(addresses)<=16)
        allowed={ipaddress.ip_address(a) for a in approved_addresses}
        actual={ipaddress.ip_address(a) for a in addresses}
        need(actual<=allowed)
        for addr in actual:
            need(addr.is_global and not (addr.is_multicast or addr.is_loopback or addr.is_link_local
                or addr.is_reserved or addr.is_unspecified or addr.is_private)
                and not (isinstance(addr,ipaddress.IPv6Address) and addr.ipv4_mapped))
        return tuple(sorted(str(a) for a in actual))
    except Exception:
        raise Denied("destination denied") from None


def ai_payload(metadata,external_enabled=False):
    """No record text or tool instructions accepted; outbound remains disabled."""
    need(external_enabled is True and type(metadata) is dict and set(metadata)=={"record_count"})
    count=metadata["record_count"]
    need(type(count) is int and 0<=count<=1000)
    return canonical({"record_count":count})
