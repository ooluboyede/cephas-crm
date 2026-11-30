"""Quiescent disposable cutover; not a live multi-store checkpoint service."""
import hashlib
import json
import os
import re
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path
from authority_receipt import verify_signature, canonical
from independent_authority import R2Proof, Head, demand
from recovery_bundle import COMPONENTS
from broker import Denied

DOMAIN=b"CEPHAS-CRM-CUTOVER-MANIFEST-V1\x00"
FILES=COMPONENTS-{"database.dump"}
PROBE=Path(__file__).resolve().parent.parent/"universal_licence"/"recovery_probe.mjs"


def digest(data):
    return hashlib.sha256(data).hexdigest()


class CutoverAuthority(R2Proof):
    """One checkpoint per disposable deployment; all callers trusted."""
    def configure(self,files,clock):
        demand(set(files)==FILES)
        self.files={k:Path(v) for k,v in files.items()}
        self.clock=clock
        self.cutover_floor=self.local.parent/"cutover-floor.json"

    def _hashes(self):
        result={}
        for name,path in self.files.items():
            demand(path.is_file() and not path.is_symlink() and path.stat().st_size<=4*1024*1024)
            # Snapshot requires all writers quiesced. Reject active sidecars.
            for suffix in ("-wal","-shm","-journal"):
                demand(not Path(str(path)+suffix).exists())
            result[name]=digest(path.read_bytes())
        return result

    def _runtime(self):
        for name in ("jobs.sqlite","replay.sqlite"):
            path=self.files[name]
            with closing(sqlite3.connect(path.resolve(strict=True).as_uri()+"?mode=ro",uri=True)) as db:
                db.execute("PRAGMA query_only=ON")
                demand(db.execute("PRAGMA integrity_check").fetchall()==[("ok",)])
                demand(db.execute("SELECT deployment FROM identity").fetchall()==[(self.deployment,)])
                if name=="jobs.sqlite":
                    demand(db.execute("SELECT count(*) FROM jobs").fetchone()[0]<=1024)
        result=subprocess.run(["node",str(PROBE),str(self.files["licence-state.sqlite"].parent),
                               str(self.clock())],capture_output=True,text=True,timeout=10)
        demand(result.returncode==0)
        status=json.loads(result.stdout)
        demand(set(status)=={"licenceDigest","snapshotDigest","usage"})
        return status

    def retain_cutover(self):
        def capture(head):
            demand(head.phase=="quarantine")
            self._match(head,active=False)
            revision,receipt=self.witness.read()
            hashes=self._hashes()
            status=self._runtime()
            demand(self._hashes()==hashes)
            backups=self.authority.query("SELECT digest FROM anchor.backup_checkpoint WHERE singleton")
            demand(len(backups)==1 and re.fullmatch(r"[0-9a-f]{64}",backups[0]))
            body=canonical({"version":1,"deployment":self.deployment,"epoch":head.epoch,
                "revision":revision,"receipt":receipt,"audit_sequence":head.audit_sequence,
                "audit_digest":head.digest,"bundle":backups[0],"files":hashes,"runtime":status})
            signature=self.signer.sign(body,DOMAIN)
            verify_signature(self.public,body,signature,DOMAIN)
            record=canonical({"body":body.hex(),"signature":signature.hex()})
            # Witness-first: interruption blocks cutover, no replacement.
            fd=os.open(self.cutover_floor,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"wb") as handle:
                handle.write(record)
                handle.flush()
                os.fsync(handle.fileno())
            fd=os.open(self.cutover_floor.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            self.authority.query("CREATE TABLE anchor.cutover_manifest(singleton boolean PRIMARY KEY CHECK(singleton), body text NOT NULL, signature text NOT NULL)")
            self.authority.query(f"INSERT INTO anchor.cutover_manifest VALUES(true,'{body.hex()}','{signature.hex()}')")
            return digest(record)
        return self._locked(capture)

    def activate(self,expected_epoch):
        def cutover(head):
            demand(head.phase=="quarantine" and head.epoch==expected_epoch)
            self._match(head,active=False)
            demand(self.cutover_floor.is_file() and not self.cutover_floor.is_symlink()
                   and self.cutover_floor.stat().st_size<=8192)
            raw=self.cutover_floor.read_bytes()
            retained=json.loads(raw)
            demand(canonical(retained)==raw and set(retained)=={"body","signature"})
            rows=self.authority.query("SELECT body,signature FROM anchor.cutover_manifest WHERE singleton")
            demand(rows==[retained["body"]+"|"+retained["signature"]])
            body=bytes.fromhex(retained["body"])
            sig=bytes.fromhex(retained["signature"])
            verify_signature(self.public,body,sig,DOMAIN)
            manifest=json.loads(body)
            demand(canonical(manifest)==body)
            demand(set(manifest)=={"version","deployment","epoch","revision","receipt",
                                   "audit_sequence","audit_digest","bundle","files","runtime"})
            demand(manifest["version"]==1 and manifest["deployment"]==self.deployment
                   and manifest["epoch"]==head.epoch)
            demand((manifest["revision"],manifest["receipt"])==self.witness.read())
            demand((manifest["audit_sequence"],manifest["audit_digest"])==(head.audit_sequence,head.digest))
            demand(self.authority.query("SELECT digest FROM anchor.backup_checkpoint WHERE singleton")==[manifest["bundle"]])
            demand(self._hashes()==manifest["files"])
            demand(self._runtime()==manifest["runtime"])
            demand(self._hashes()==manifest["files"])
            self.authority.query("UPDATE anchor.head SET phase='active' WHERE singleton")
            return Head(head.sequence,head.epoch,"active",head.audit_sequence,head.digest)
        return self._locked(cutover)
