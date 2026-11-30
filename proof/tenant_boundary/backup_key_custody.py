"""Synthetic two-custodian key wrapping, not customer HSM or approval service."""
import hashlib
import hmac
import re
import subprocess
from pathlib import Path
from integration_boundary import canonical, need
from broker import Denied

DOMAIN=b"CEPHAS-CRM-BACKUP-KEY-CUSTODY-V1\x00"


def _run(args,data=b""):
    return subprocess.run(["openssl",*args],input=data,capture_output=True,
                          timeout=10,check=True).stdout


def _binding(context,purpose):
    need(type(context) is dict and set(context)=={"deployment","epoch","bundle_digest"})
    for k in ("deployment","epoch"):
        need(type(context[k]) is str and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",context[k]))
    need(type(context["bundle_digest"]) is str and re.fullmatch(r"[0-9a-f]{64}",context["bundle_digest"]))
    need(purpose in ("encryption","authentication"))
    return hashlib.sha256(DOMAIN+canonical({"context":context,"purpose":purpose})).digest()


def _public(path,private=False):
    path=Path(path)
    need(path.is_file() and not path.is_symlink())
    args=["pkey","-in",str(path),"-pubout","-outform","DER"]
    if not private:
        args.insert(1,"-pubin")
    return _run(args)


def _oaep(path,data,decrypt):
    args=["pkeyutl","-decrypt" if decrypt else "-encrypt","-inkey",str(path)]
    if not decrypt:
        args.append("-pubin")
    args+=["-pkeyopt","rsa_padding_mode:oaep","-pkeyopt","rsa_oaep_md:sha256",
           "-pkeyopt","rsa_mgf1_md:sha256"]
    return _run(args,data)


def wrap_pair(encryption,authentication,encryption_public,authentication_public,context):
    try:
        need(type(encryption) is bytes and type(authentication) is bytes and
             len(encryption)==len(authentication)==32 and encryption!=authentication)
        a,b=_public(encryption_public),_public(authentication_public)
        need(a!=b)
        record={"version":1,"context":context}
        for purpose,key,path,public in (("encryption",encryption,encryption_public,a),
                                       ("authentication",authentication,authentication_public,b)):
            capsule=_oaep(path,_binding(context,purpose)+key,False)
            need(len(capsule)==384)  # synthetic profile RSA-3072
            record[purpose]={"fingerprint":hashlib.sha256(public).hexdigest(),"capsule":capsule.hex()}
        return canonical(record)
    except Exception:
        raise Denied("key custody denied") from None


def recover_pair(raw,expected_digest,context,encryption_private,authentication_private):
    import json
    try:
        need(type(raw) is bytes and 0<len(raw)<=4096)
        need(type(expected_digest) is str and hmac.compare_digest(hashlib.sha256(raw).hexdigest(),expected_digest))
        obj=json.loads(raw)
        need(canonical(obj)==raw and set(obj)=={"version","context","encryption","authentication"})
        need(type(obj["version"]) is int and obj["version"]==1 and obj["context"]==context)
        keys=[]
        fingerprints=[]
        for purpose,path in (("encryption",encryption_private),("authentication",authentication_private)):
            row=obj[purpose]
            need(set(row)=={"fingerprint","capsule"})
            public=_public(path,True)
            fingerprint=hashlib.sha256(public).hexdigest()
            need(row["fingerprint"]==fingerprint)
            fingerprints.append(fingerprint)
            need(type(row["capsule"]) is str and re.fullmatch(r"[0-9a-f]{768}",row["capsule"]))
            plain=_oaep(path,bytes.fromhex(row["capsule"]),True)
            need(len(plain)==64 and hmac.compare_digest(plain[:32],_binding(context,purpose)))
            keys.append(plain[32:])
        need(fingerprints[0]!=fingerprints[1] and keys[0]!=keys[1])
        return tuple(keys)
    except Exception:
        raise Denied("key recovery denied") from None
