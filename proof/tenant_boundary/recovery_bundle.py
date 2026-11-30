"""Disposable encrypted backup envelope. No production key custody or deployment."""
import base64
import hashlib
import hmac
import json
import os
import re
import subprocess
from integration_boundary import canonical, need
from broker import Denied

DOMAIN=b"CEPHAS-CRM-BACKUP-V1\x00"
MAGIC=b"CEPHAS-BACKUP-1\x00"
MAX=8*1024*1024
COMPONENTS=frozenset({"database.dump","recovery.sqlite","jobs.sqlite","replay.sqlite",
                      "licence-state.sqlite","licence-config.json","licence.json","snapshot.json"})
META=frozenset({"deployment","epoch","receipt_revision","receipt_digest","audit_sequence","audit_digest"})


def _keys(encryption,authentication):
    need(type(encryption) is bytes and type(authentication) is bytes
         and len(encryption)==len(authentication)==32 and encryption!=authentication)


def _metadata(metadata):
    need(type(metadata) is dict and set(metadata)==META)
    for k in ("deployment","epoch"):
        need(type(metadata[k]) is str and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",metadata[k]))
    for k in ("receipt_digest","audit_digest"):
        need(type(metadata[k]) is str and re.fullmatch(r"[0-9a-f]{64}",metadata[k]))
    need(type(metadata["receipt_revision"]) is int and 1<=metadata["receipt_revision"]<=2**53-1)
    need(type(metadata["audit_sequence"]) is int and 0<=metadata["audit_sequence"]<=2**53-1)


def _crypt(data,key,decrypt=False):
    # Pass the random secret via a private inherited descriptor, not argv/env.
    # OpenSSL PBKDF2 with random salt and AES-256-CTR; authenticity is verified
    # before decryption using independent HMAC key (encrypt-then-MAC).
    r,w=os.pipe()
    try:
        try:
            os.write(w,key.hex().encode("ascii")+b"\n")
        finally:
            os.close(w)
        cmd=["openssl","enc","-aes-256-ctr","-pbkdf2","-iter","200000",
             "-md","sha256","-salt","-pass",f"fd:{r}"]
        if decrypt:
            cmd.append("-d")
        result=subprocess.run(cmd,input=data,capture_output=True,pass_fds=(r,),timeout=15,check=True)
        need(len(result.stdout)<=MAX+64)
        return result.stdout
    finally:
        os.close(r)


def seal(components,metadata,encryption,authentication):
    try:
        _keys(encryption,authentication)
        _metadata(metadata)
        need(type(components) is dict and set(components)==COMPONENTS)
        need(all(type(v) is bytes and 0<len(v)<=MAX for v in components.values()))
        need(sum(map(len,components.values()))<=MAX//2)
        entries={k:{"sha256":hashlib.sha256(v).hexdigest(),
                    "data":base64.b64encode(v).decode("ascii")} for k,v in components.items()}
        plain=canonical({"version":1,"metadata":metadata,"components":entries})
        need(len(plain)<=MAX)
        encrypted=MAGIC+_crypt(plain,encryption)
        return encrypted+hmac.digest(authentication,DOMAIN+encrypted,"sha256")
    except Exception:
        raise Denied("backup denied") from None


def open_bundle(raw,expected_digest,expected_metadata,encryption,authentication):
    """Return verified bytes only; never write, extract paths or activate service."""
    try:
        _keys(encryption,authentication)
        _metadata(expected_metadata)
        need(type(raw) is bytes and len(MAGIC)+48<len(raw)<=MAX+128 and raw.startswith(MAGIC))
        need(type(expected_digest) is str and re.fullmatch(r"[0-9a-f]{64}",expected_digest))
        need(hmac.compare_digest(hashlib.sha256(raw).hexdigest(),expected_digest))
        encrypted,mac=raw[:-32],raw[-32:]
        need(hmac.compare_digest(hmac.digest(authentication,DOMAIN+encrypted,"sha256"),mac))
        plain=_crypt(encrypted[len(MAGIC):],encryption,True)
        obj=json.loads(plain)
        need(canonical(obj)==plain and set(obj)=={"version","metadata","components"})
        need(type(obj["version"]) is int and obj["version"]==1 and obj["metadata"]==expected_metadata)
        entries=obj["components"]
        need(type(entries) is dict and set(entries)==COMPONENTS)
        result={}
        for k,v in entries.items():
            need(type(v) is dict and set(v)=={"sha256","data"})
            value=base64.b64decode(v["data"],validate=True)
            need(0<len(value)<=MAX and base64.b64encode(value).decode("ascii")==v["data"])
            need(hashlib.sha256(value).hexdigest()==v["sha256"])
            result[k]=value
        need(sum(map(len,result.values()))<=MAX//2)
        return result
    except Exception:
        raise Denied("restore denied") from None
