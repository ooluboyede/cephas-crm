"""Disposable composition of actor authorization, signed grant and audit anchor."""
import hashlib
import json
import re
from independent_authority import R2Proof, Head, ZERO, demand, identifier
from actor_broker import ActorBroker


class IntegratedMutationAuthority(R2Proof):
    def __init__(self,primary,authority,local):
        primary.query("TRUNCATE entproof.audit,entproof.contact,entproof.grant_state")
        super().__init__(primary,authority,local)

    def _chain(self):
        # This profile exclusively uses the licensed contact audit, not r2.apply.
        demand(super().local_head()==(0,ZERO))
        grants=self.primary.query("SELECT licence_digest,snapshot_digest,cap,used FROM entproof.grant_state")
        rows=self.primary.query("SELECT encode(convert_to(to_jsonb(a)::text,'UTF8'),'hex') FROM entproof.audit a ORDER BY seq")
        targets=[]
        chain=[ZERO]
        if not grants:
            demand(not rows)
        else:
            demand(len(grants)==1)
            licence,snapshot,cap,used=grants[0].split("|")
            demand(re.fullmatch(r"[0-9a-f]{64}",licence) and re.fullmatch(r"[0-9a-f]{64}",snapshot))
            demand(int(used)==len(rows)<=int(cap))
            for n,raw in enumerate(rows,1):
                body=bytes.fromhex(raw)
                event=json.loads(body)
                demand(event["seq"]==n and event["tenant"]=="A" and event["bu"]=="1")
                demand(event["actor"] in ("proof_alice_a1","proof_charlie_a1"))
                demand(event["action"]=="create_contact" and event["licence_digest"]==licence
                       and event["snapshot_digest"]==snapshot and event["cap"]==int(cap))
                identifier(event["request_id"])
                targets.append(identifier(event["target"]))
                chain.append(hashlib.sha256(b"CEPHAS-CRM-MUTATION-V1:"+bytes.fromhex(chain[-1])+body).hexdigest())
        demand(self.primary.query("SELECT tenant,bu,target FROM entproof.contact ORDER BY tenant,bu,target")
               ==["A|1|"+t for t in sorted(targets)])
        return chain

    def local_head(self):
        chain=self._chain()
        return len(chain)-1,chain[-1]

    def _grant_matches(self,claim,epoch):
        demand(set(claim)=={"licence","snapshot","cap","expiry"})
        for k in ("licence","snapshot"):
            demand(type(claim[k]) is str and re.fullmatch(r"[0-9a-f]{64}",claim[k]))
        demand(type(claim["cap"]) is int and 0<=claim["cap"]<=2**53-1)
        demand(type(claim["expiry"]) is int and 0<claim["expiry"]<=2**53-1)
        expected=f"{claim['licence']}|{claim['snapshot']}|{claim['cap']}|{claim['expiry']}|{epoch}|t"
        demand(self.primary.query("SELECT licence_digest,snapshot_digest,cap,round(extract(epoch FROM expires)*1000)::bigint,epoch,enabled FROM entproof.grant_state")==[expected])

    def fenced_mutation(self,actor,tenant,bu,request,target,factory,claim,session_check,expected_epoch=None):
        # All service callbacks are injected by trusted SessionGate setup.
        identifier(request)
        identifier(target)
        demand((tenant,bu)==("A","1") and actor in ("alice","charlie"))
        role="proof_"+actor+"_a1"
        outcome=[]
        def apply(head):
            self._match(head)
            demand(expected_epoch is None or head.epoch==expected_epoch)
            initial=claim("current")
            self._grant_matches(initial,head.epoch)
            s=factory(role)
            try:
                s.query("BEGIN ISOLATION LEVEL READ COMMITTED")
                s.query("SET LOCAL lock_timeout='5s'")
                identity=ActorBroker._identity(s,role)
                s.query(f"SELECT auth.bind_self('A','1','{head.epoch}')")
                result=s.query(f"SELECT entproof.create_contact('{request}','{target}','{head.epoch}')")
                demand(result in (["applied"],["duplicate"]))
                demand(ActorBroker._identity(s,role)==identity)
                demand(s.query("SELECT auth.allowed('A','1')")==["t"])
                demand(claim("current")==initial)
                session_check()
                s.query("COMMIT")
            finally:
                # If any precommit check fails, disconnect rolls back.
                s.close()
            chain=self._chain()
            demand(len(chain)>head.audit_sequence and chain[head.audit_sequence]==head.digest)
            outcome.append(result[0])
            if result==["duplicate"]:
                demand(len(chain)==head.audit_sequence+1)
                return head
            demand(len(chain)==head.audit_sequence+2)
            digest=chain[-1]
            rows=self.authority.query(f"UPDATE anchor.head SET audit_seq=audit_seq+1,digest='{digest}' WHERE singleton RETURNING audit_seq")
            demand(rows==[str(head.audit_sequence+1)])
            return Head(head.sequence,head.epoch,head.phase,head.audit_sequence+1,digest)
        self._locked(apply)
        return outcome[0]
