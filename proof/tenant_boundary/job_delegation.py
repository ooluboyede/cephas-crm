"""Disposable explicit approval and worker dispatch. No external queue or AI client."""
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
from contextlib import closing
from pathlib import Path
from integration_boundary import canonical, parse, ident, contact_body, need
from broker import Denied

APPROVAL=b"CEPHAS-CRM-ACTION-APPROVAL-V1\x00"
WORKLOAD=b"CEPHAS-CRM-WORKLOAD-CLAIM-V1\x00"
FIELDS={"version","job","deployment","epoch","actor","tenant","bu","revision",
        "operation","body_sha256","worker","issued","expires"}


def signed(key,domain,payload):
    return canonical({"payload":payload,"signature":hmac.new(
        key,domain+canonical(payload),hashlib.sha256).hexdigest()})


def verified(key,domain,raw):
    obj=parse(raw,4096)
    need(set(obj)=={"payload","signature"} and type(obj["payload"]) is dict)
    need(type(obj["signature"]) is str and re.fullmatch(r"[0-9a-f]{64}",obj["signature"]))
    need(hmac.compare_digest(raw,signed(key,domain,obj["payload"])))
    return obj["payload"]


class JobJournal:
    def __init__(self,path,deployment):
        self.path=Path(path)
        self.deployment=deployment

    def connect(self):
        need(self.path.is_file() and not self.path.is_symlink())
        return sqlite3.connect(self.path.resolve(strict=True).as_uri()+"?mode=rw",
                               uri=True,timeout=3,isolation_level=None)

    def initialize(self):
        fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        os.close(fd)
        with closing(self.connect()) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE identity(deployment TEXT PRIMARY KEY, floor INTEGER NOT NULL) STRICT")
            db.execute("INSERT INTO identity VALUES(?,0)",(self.deployment,))
            db.execute("""CREATE TABLE jobs(id TEXT PRIMARY KEY, approval BLOB NOT NULL, body BLOB NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('pending','running','completed','cancelled','uncertain'))) STRICT""")
            db.commit()
        fd=os.open(self.path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _transaction(self,now,fn):
        try:
            with closing(self.connect()) as db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
                rows=db.execute("SELECT deployment,floor FROM identity").fetchall()
                need(len(rows)==1 and rows[0][0]==self.deployment)
                need(type(now) is int and rows[0][1]<=now<=2**53-1)
                db.execute("UPDATE identity SET floor=?",(now,))
                result=fn(db)
                db.commit()
                return result
        except Exception:
            raise Denied("job denied") from None

    def put(self,job,approval,body,now):
        def action(db):
            need(db.execute("SELECT count(*) FROM jobs").fetchone()[0]<1024)
            db.execute("INSERT INTO jobs VALUES(?,?,?,'pending')",(job,approval,body))
        self._transaction(now,action)

    def pending(self,job,now):
        def action(db):
            row=db.execute("SELECT approval,body,state FROM jobs WHERE id=?",(job,)).fetchone()
            need(row is not None and row[2]=="pending")
            return row[:2]
        return self._transaction(now,action)

    def claim(self,job,approval,body,now):
        def action(db):
            need(db.execute("UPDATE jobs SET state='running' WHERE id=? AND approval=? AND body=? AND state='pending'",
                            (job,approval,body)).rowcount==1)
        self._transaction(now,action)

    def transition(self,job,source,target,now):
        need((source,target) in {("pending","cancelled"),("running","completed"),("running","uncertain")})
        def action(db):
            need(db.execute("UPDATE jobs SET state=? WHERE id=? AND state=?",
                            (target,job,source)).rowcount==1)
        self._transaction(now,action)


class DelegationBoundary:
    """Trusted approval issuer and worker coordinator; no bearer session in queue."""
    def __init__(self,authority,gate,factory,claim,journal,clock,approval_key,worker_key):
        need(journal.deployment==authority.deployment)
        need(type(approval_key) is bytes and type(worker_key) is bytes
             and len(approval_key)==len(worker_key)==32 and approval_key!=worker_key)
        self.authority=authority
        self.gate=gate
        self.factory=factory
        self.claim=claim
        self.journal=journal
        self.clock=clock
        self._approval_key=approval_key
        self._worker_key=worker_key

    def _revision(self,actor):
        need(actor in ("alice","charlie"))
        # Trusted coordinator reads protected registry, never exposes it to worker.
        rows=self.authority.primary.query(
            f"SELECT revision FROM auth.membership WHERE principal='{actor}' AND tenant='A' AND bu='1' AND active")
        need(len(rows)==1 and re.fullmatch(r"[1-9][0-9]*",rows[0]))
        revision=int(rows[0])
        need(revision<=2**53-1)
        return revision

    def _check(self,p,body,now):
        need(set(p)==FIELDS and type(p["version"]) is int and p["version"]==1)
        need(p["deployment"]==self.authority.deployment and p["worker"]=="worker1")
        need((p["tenant"],p["bu"])==("A","1") and p["operation"]=="create_contact")
        need(len(ident(p["job"]))==64 and p["actor"] in ("alice","charlie"))
        need(p["body_sha256"]==hashlib.sha256(body).hexdigest())
        need(all(type(v) is int and 0<=v<=2**53-1 for v in
                 (now,p["issued"],p["expires"],p["revision"])))
        need(p["issued"]<=now<p["expires"] and 0<p["expires"]-p["issued"]<=60)
        need(self._revision(p["actor"])==p["revision"])
        return contact_body(body)

    def approve(self,session,tenant,bu,body):
        # This method represents an explicit human approval, not model output.
        try:
            contact_body(body)
            actor=self.gate.approve_contact_actor(session,tenant,bu)
            head=self.authority.guard()
            self.authority._grant_matches(self.claim("current"),head.epoch)
            now=self.clock()
            job=secrets.token_hex(32)
            p={"version":1,"job":job,"deployment":self.authority.deployment,
               "epoch":head.epoch,"actor":actor,"tenant":tenant,"bu":bu,
               "revision":self._revision(actor),"operation":"create_contact",
               "body_sha256":hashlib.sha256(body).hexdigest(),"worker":"worker1",
               "issued":now,"expires":now+60}
            self._check(p,body,now)
            approval=signed(self._approval_key,APPROVAL,p)
            self.journal.put(job,approval,body,now)
            return job,hashlib.sha256(approval).hexdigest()
        except Exception:
            raise Denied("approval denied") from None

    def cancel(self,session,job):
        try:
            now=self.clock()
            approval,body=self.journal.pending(ident(job),now)
            p=verified(self._approval_key,APPROVAL,approval)
            actor=self.gate.approve_contact_actor(session,p["tenant"],p["bu"])
            need(actor==p["actor"] and p["job"]==job and p["deployment"]==self.authority.deployment)
            self.journal.transition(job,"pending","cancelled",now)
        except Exception:
            raise Denied("cancellation denied") from None

    def execute(self,envelope):
        acquired=False
        try:
            w=verified(self._worker_key,WORKLOAD,envelope)
            need(set(w)=={"version","worker","job","approval_sha256","issued","expires","deployment"})
            need(type(w["version"]) is int and w["version"]==1 and w["worker"]=="worker1")
            need(w["deployment"]==self.authority.deployment)
            now=self.clock()
            need(all(type(v) is int and 0<=v<=2**53-1 for v in (now,w["issued"],w["expires"])))
            need(w["issued"]<=now<w["expires"] and 0<w["expires"]-w["issued"]<=30)
            job=ident(w["job"])
            approval,body=self.journal.pending(job,now)
            need(w["approval_sha256"]==hashlib.sha256(approval).hexdigest())
            p=verified(self._approval_key,APPROVAL,approval)
            need(job==p["job"])
            target=self._check(p,body,now)
            need(self.authority.guard().epoch==p["epoch"])
            self.journal.claim(job,approval,body,now)
            acquired=True
            def check():
                current=self.clock()
                need(now<=current<w["expires"])
                self._check(p,body,current)
            check()
            result=self.authority.fenced_mutation(p["actor"],"A","1",job,target,
                self.factory,self.claim,check,expected_epoch=p["epoch"])
            need(result=="applied")
            check()
            self.journal.transition(job,"running","completed",self.clock())
            return result
        except Exception:
            if acquired:
                try:
                    self.journal.transition(job,"running","uncertain",self.clock())
                except Exception:
                    pass  # retained running is also non-retryable
            raise Denied("job denied") from None
