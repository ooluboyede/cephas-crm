"""Disposable real PostgreSQL proof; no customer data or production secrets."""
import os
import json
import re
import secrets
import subprocess
import time
import unittest
import tempfile
import sqlite3
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from broker import Broker, Denied
from actor_broker import ActorBroker
from oidc_boundary import OIDCVerifier, SessionGate
from oidc_fixture import TestIdP
from licence_bridge import ReadEntitlement
from independent_authority import R2Proof, AuthorityDenied
from integrated_mutation import IntegratedMutationAuthority
from integration_boundary import IntegrationBoundary, Identity, ReplayJournal, canonical, DOMAIN, approved_destination, ai_payload
from job_delegation import DelegationBoundary, JobJournal, signed, WORKLOAD
from protected_transport import connection_plan, tls_exchange, post_disabled
from recovery_bundle import seal, open_bundle, COMPONENTS
from cutover_checkpoint import CutoverAuthority
from deployment_probe import ComposeProbe
from backup_key_custody import wrap_pair, recover_pair
from recovery_state import RecoveryState, initialize, advance, read_state

ROOT = Path(__file__).resolve().parent
NAME = "cephas-proof-" + secrets.token_hex(6)
AUTHORITY_NAME = NAME + "-authority"
AUTHORITY_PASSWORD = secrets.token_hex(24)
PASSWORDS = {role: secrets.token_hex(24) for role in
             ("postgres", "proof_runtime", "proof_issuer_a", "proof_issuer_b",
              "proof_a1", "proof_a2", "proof_b1", "proof_b2",
              "proof_alice_a1", "proof_charlie_a1", "proof_bob_b1")}
PINNED_IMAGE = "postgres@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328"
IMAGE = os.environ.get("PROOF_POSTGRES_IMAGE", PINNED_IMAGE)
if IMAGE != PINNED_IMAGE:
    raise RuntimeError("unreviewed PostgreSQL image override")


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], check=True, text=True, **kwargs)


def command(role, container=NAME, password=None):
    return ["docker", "exec", "-i", "-e", "PGPASSWORD=" + (PASSWORDS[role] if password is None else password),
            "-e", "PGOPTIONS=-c client_min_messages=error",
            container, "psql", "-X", "-qAt", "-h", "127.0.0.1", "-U", role,
            "-d", "postgres", "-P", "pager=off"]


class Session:
    def __init__(self, role, container=NAME, password=None):
        self.p = subprocess.Popen(command(role, container, password), stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, bufsize=1)

    def query(self, sql, state="00000"):
        marker = "END_" + secrets.token_hex(8)
        self.p.stdin.write(sql.rstrip(";") + ";\n\\echo " + marker + " :SQLSTATE\n")
        self.p.stdin.flush()
        lines = []
        while True:
            line = self.p.stdout.readline()
            if not line:
                raise AssertionError("psql terminated before result")
            line = line.rstrip("\n")
            if line.startswith(marker + " "):
                actual = line.split()[-1]
                break
            lines.append(line)
        if actual != state:
            raise AssertionError(f"expected SQLSTATE {state}, received {actual}")
        return lines if state == "00000" else []

    def reset(self):
        # Trusted checkout boundary, never hand a raw psql session to a new actor
        # until rollback and DISCARD ALL both complete. Failure => discard session.
        self.query("ROLLBACK")
        self.query("DISCARD ALL")

    def close(self):
        try:
            self.p.stdin.write("\\q\n")
            self.p.stdin.flush()
        except (BrokenPipeError, ValueError, OSError):
            pass
        try:
            self.p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()
        try:
            self.p.stdin.close()
        except (BrokenPipeError, OSError):
            pass
        self.p.stdout.close()


class Boundary(unittest.TestCase):
    def setUp(self):
        self.sessions = []
        self.admin = self.open("postgres")
        self.a = self.open("proof_runtime")
        self.ia = self.open("proof_issuer_a")
        self.ib = self.open("proof_issuer_b")

    def tearDown(self):
        for session in reversed(self.sessions):
            session.close()

    def open(self, role):
        session = Session(role)
        self.sessions.append(session)
        return session

    def begin(self, session=None, isolation="READ COMMITTED"):
        s = session or self.a
        s.query("BEGIN ISOLATION LEVEL " + isolation)
        pid, xid = s.query("SELECT pg_backend_pid(),pg_current_xact_id()")[0].split("|")
        self.assertRegex(pid, r"^\d+$")
        self.assertRegex(xid, r"^\d+$")
        return pid, xid

    def issue(self, binding, tenant="A", bu="1", issuer=None, state="00000"):
        pid, xid = binding
        return (issuer or self.ia).query(
            f"SELECT auth.issue({pid},'{xid}'::xid8,'{tenant}','{bu}')", state)

    def values(self, s=None):
        return (s or self.a).query("SELECT value FROM crm.item ORDER BY tenant,bu,id")

    def broker(self, factory=Session):
        tokens = {actor: secrets.token_hex(32) for actor in ("alice", "bob")}
        # Explicit trusted test-operator setup; never adopt restored DB state in production.
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        journal = Path(directory.name) / "recovery.sqlite"
        epoch = self.admin.query("SELECT value FROM auth.epoch")[0]
        initialize(journal, epoch)
        return Broker(tokens, factory, lambda: read_state(journal)), tokens

    def actor_epoch(self):
        return self.admin.query("SELECT value FROM auth.epoch")[0]

    def test_f01_legacy_issuer_cannot_target_actor_connections(self):
        alice = self.open("proof_alice_a1")
        charlie = self.open("proof_charlie_a1")
        for target in (alice, charlie):
            binding = self.begin(target)
            self.issue(binding, state="42501")
            self.assertEqual(self.values(target), [])
            target.query("ROLLBACK")

    def test_f01_same_scope_actor_binding_and_revocation(self):
        alice = self.open("proof_alice_a1")
        charlie = self.open("proof_charlie_a1")
        epoch = self.actor_epoch()
        for target in (alice, charlie):
            self.begin(target)
            target.query(f"SELECT auth.bind_self('A','1','{epoch}')")
            self.assertEqual(self.values(target), ["A1"])
        self.admin.query("UPDATE auth.membership SET active=false,revision=revision+1 WHERE principal='alice' AND tenant='A' AND bu='1'")
        try:
            self.assertEqual(self.values(alice), [])
            self.assertEqual(self.values(charlie), ["A1"])
        finally:
            alice.query("ROLLBACK")
            charlie.query("ROLLBACK")
            self.admin.query("UPDATE auth.membership SET active=true,revision=revision+1 WHERE principal='alice' AND tenant='A' AND bu='1'")

    def test_f01_actor_cannot_switch_or_issue_foreign_context(self):
        actor = self.open("proof_alice_a1")
        victim = self.open("proof_charlie_a1")
        binding = self.begin(victim)
        self.issue(binding, issuer=actor, state="42501")
        actor.query("SET ROLE proof_charlie_a1", "42501")
        actor.query("SET SESSION AUTHORIZATION proof_charlie_a1", "42501")
        self.begin(actor)
        actor.query(f"SELECT auth.bind_self('B','1','{self.actor_epoch()}')", "42501")
        actor.query("ROLLBACK")
        self.assertEqual(self.values(victim), [])
        victim.query("ROLLBACK")

    def test_f01_self_binding_one_transaction_and_read_only(self):
        actor = self.open("proof_alice_a1")
        epoch = self.actor_epoch()
        self.begin(actor)
        actor.query(f"SELECT auth.bind_self('A','1','{epoch}')")
        self.assertEqual(self.values(actor), ["A1"])
        actor.query(f"SELECT auth.bind_self('A','1','{epoch}')", "23505")
        actor.query("ROLLBACK")
        self.assertEqual(self.values(actor), [])
        self.begin(actor)
        actor.query(f"SELECT auth.bind_self('A','1','{epoch}')")
        actor.query("UPDATE crm.item SET value='no'", "42501")
        actor.query("ROLLBACK")

    def test_f01_actor_broker_selects_connection_from_authenticated_identity(self):
        tokens = {a: secrets.token_hex(32) for a in ("alice","charlie","bob")}
        epoch = self.actor_epoch()
        state = RecoveryState(1, epoch)
        broker = ActorBroker(tokens, Session, lambda: state)
        self.assertEqual(broker.execute(tokens["alice"],"A","1","list_items"),["A1"])
        self.assertEqual(broker.execute(tokens["charlie"],"A","1","list_notes"),["note-A1"])
        self.assertEqual(broker.execute(tokens["bob"],"B","1","list_items"),["B1"])
        with self.assertRaises(Denied):
            broker.execute(tokens["alice"],"B","1","list_items")
        with self.assertRaises(Denied):
            broker.execute("0"*64,"A","1","list_items")

    def test_f01_broker_rejects_substituted_same_scope_connection(self):
        tokens = {a: secrets.token_hex(32) for a in ("alice","charlie","bob")}
        state = RecoveryState(1,self.actor_epoch())
        def substitute(role):
            return Session("proof_charlie_a1" if role=="proof_alice_a1" else role)
        broker = ActorBroker(tokens, substitute, lambda: state)
        with self.assertRaises(Denied):
            broker.execute(tokens["alice"],"A","1","list_items")

    def test_f01_same_actor_sessions_do_not_share_binding(self):
        first = self.open("proof_alice_a1")
        second = self.open("proof_alice_a1")
        epoch = self.actor_epoch()
        self.begin(first)
        self.begin(second)
        first.query(f"SELECT auth.bind_self('A','1','{epoch}')")
        self.assertEqual(self.values(first), ["A1"])
        self.assertEqual(self.values(second), [])
        second.query(f"SELECT auth.bind_self('A','1','{epoch}')")
        first.query("ROLLBACK")
        self.assertEqual(self.values(second), ["A1"])
        second.query("ROLLBACK")

    def test_f01_concurrent_actor_broker_requests(self):
        from threading import Barrier
        tokens = {a: secrets.token_hex(32) for a in ("alice","charlie","bob")}
        state = RecoveryState(1,self.actor_epoch())
        barrier = Barrier(3, timeout=10)
        broker = ActorBroker(tokens,Session,lambda: state)
        def call(actor,tenant,operation):
            barrier.wait()
            return broker.execute(tokens[actor],tenant,"1",operation)
        with ThreadPoolExecutor(max_workers=3) as pool:
            futures = [pool.submit(call,*args) for args in (
                ("alice","A","list_items"),("charlie","A","list_notes"),("bob","B","list_items"))]
            self.assertEqual([future.result(timeout=20) for future in futures],
                             [["A1"],["note-A1"],["B1"]])

    def test_f01_broker_detects_same_role_transaction_replacement(self):
        tokens = {a: secrets.token_hex(32) for a in ("alice","charlie","bob")}
        state = RecoveryState(1,self.actor_epoch())
        class ReplaceAfterRead(Session):
            def query(self, sql, state_code="00000"):
                rows = super().query(sql,state_code)
                if sql.startswith("SELECT value FROM crm.item"):
                    super().query("ROLLBACK")
                    super().query("BEGIN ISOLATION LEVEL READ COMMITTED")
                    super().query(f"SELECT auth.bind_self('A','1','{state.epoch}')")
                return rows
        broker = ActorBroker(tokens,ReplaceAfterRead,lambda: state)
        with self.assertRaises(Denied):
            broker.execute(tokens["alice"],"A","1","list_items")

    def test_f01_actor_authority_tables_and_legacy_binding_denied(self):
        actor = self.open("proof_alice_a1")
        actor.query("SELECT * FROM auth.actor_login", "42501")
        actor.query("SELECT * FROM auth.binding", "42501")
        actor.query("UPDATE auth.membership SET active=true", "42501")
        actor.query("SELECT auth.current_epoch()", "42501")
        self.ia.query(f"SELECT auth.bind_self('A','1','{self.actor_epoch()}')", "42501")
        self.a.query(f"SELECT auth.bind_self('A','1','{self.actor_epoch()}')", "42501")

    def r2_fixture(self,authority_class=R2Proof):
        authority = Session("postgres", AUTHORITY_NAME, AUTHORITY_PASSWORD)
        self.sessions.append(authority)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return authority_class(self.admin, authority, Path(directory.name) / "local.sqlite")

    def test_f02_f03_external_head_rejects_coordinated_restore(self):
        r = self.r2_fixture()
        original = r.local.read_bytes()
        dump = subprocess.run(["docker","exec","-e","PGPASSWORD="+PASSWORDS["postgres"],NAME,
            "pg_dump","-h","127.0.0.1","-U","postgres","-d","postgres","--data-only",
            "--table=r2.epoch","--table=r2.effect","--table=r2.outbox","--format=custom"],
            check=True,capture_output=True).stdout
        r.mutate("event1")
        r.quarantine()
        r.reconcile_epoch()
        r.activate(r.external().epoch)
        self.assertEqual(r.guard().sequence,2)
        self.admin.query("TRUNCATE r2.effect,r2.outbox,r2.epoch")
        subprocess.run(["docker","exec","-i","-e","PGPASSWORD="+PASSWORDS["postgres"],NAME,
            "pg_restore","-h","127.0.0.1","-U","postgres","-d","postgres","--data-only","--exit-on-error"],
            input=dump,check=True,capture_output=True)
        r.local.write_bytes(original)
        with self.assertRaises(AuthorityDenied):
            r.guard()
        with self.assertRaises(AuthorityDenied):
            r.mutate("event2")
        self.assertEqual(r.external().sequence,2)

    def test_f02_quarantine_interrupted_cutover_requires_reconciliation(self):
        r = self.r2_fixture()
        r.mutate("event1")
        r.quarantine()
        with self.assertRaises(AuthorityDenied):
            r.guard()
        with self.assertRaises(AuthorityDenied):
            r.activate(r.external().epoch)
        r.reconcile_epoch()
        with self.assertRaises(AuthorityDenied):
            r.guard()
        r.activate(r.external().epoch)
        self.assertEqual(r.guard().sequence,2)

    def test_f03_tamper_truncate_and_fork_detected(self):
        r = self.r2_fixture()
        r.mutate("event1")
        r.mutate("event2")
        self.admin.query("UPDATE r2.outbox SET payload='{}' WHERE seq=1")
        with self.assertRaises(AuthorityDenied):
            r.guard()
        self.admin.query("DELETE FROM r2.outbox")
        with self.assertRaises(AuthorityDenied):
            r.guard()
        with self.assertRaises(AuthorityDenied):
            r.mutate("event3")

    def test_f03_atomic_effect_and_outbox_rollback(self):
        r = self.r2_fixture()
        self.admin.query("BEGIN")
        self.admin.query("SELECT r2.apply('rollback1')")
        self.admin.query("ROLLBACK")
        self.assertEqual(r.guard().audit_sequence,0)
        self.assertEqual(self.admin.query("SELECT count(*) FROM r2.effect"),["0"])
        self.assertEqual(r.mutate("event1").audit_sequence,1)
        self.assertEqual(self.admin.query("SELECT count(*) FROM r2.effect"),["1"])

    def test_f02_f03_unanchored_commit_denies_until_operator_recovery(self):
        r = self.r2_fixture()
        self.admin.query("SELECT r2.apply('unanchored')")
        with self.assertRaises(AuthorityDenied):
            r.guard()
        with self.assertRaises(AuthorityDenied):
            r.mutate("event2")
        r.quarantine()
        with self.assertRaises(AuthorityDenied):
            r.reconcile_epoch()
        self.assertEqual(r.external().audit_sequence,0)

    def test_f02_authority_unavailable_and_runtime_access_denied(self):
        r = self.r2_fixture()
        self.a.query("SELECT * FROM r2.outbox","42501")
        self.a.query("SELECT r2.apply('forbidden')","42501")
        r.authority.query("DROP SCHEMA anchor CASCADE")
        with self.assertRaises(AuthorityDenied):
            r.guard()
        with self.assertRaises(AuthorityDenied):
            r.mutate("event1")

    def test_f03_receipt_tamper_and_unsigned_head_denied(self):
        r = self.r2_fixture()
        r.mutate("event1")
        head=r.external()
        r.authority.query("UPDATE anchor.head SET digest=repeat('a',64)")
        with self.assertRaises(AuthorityDenied):
            r.guard()
        r.authority.query(f"UPDATE anchor.head SET digest='{head.digest}'")
        self.assertEqual(r.guard(),head)
        r.authority.query("UPDATE anchor.receipt SET signature=repeat('0',128) WHERE revision=2")
        with self.assertRaises(AuthorityDenied):
            r.external()

    def test_f03_valid_old_receipt_replay_denied_by_live_floor(self):
        r = self.r2_fixture()
        r.mutate("event1")
        r.authority.query("DELETE FROM anchor.receipt WHERE revision=2")
        r.authority.query("UPDATE anchor.head SET audit_seq=0,digest=repeat('0',64)")
        self.admin.query("TRUNCATE r2.effect,r2.outbox")
        with self.assertRaises(AuthorityDenied):
            r.guard()

    def test_f03_rehashed_audit_fork_denied(self):
        r = self.r2_fixture()
        r.mutate("event1")
        r.mutate("event2")
        # Rewrite a valid-looking complete history with the same event count.
        self.admin.query("TRUNCATE r2.effect,r2.outbox")
        self.admin.query("SELECT r2.apply('fork1')")
        self.admin.query("SELECT r2.apply('fork2')")
        with self.assertRaises(AuthorityDenied):
            r.guard()

    def test_f02_stale_activation_epoch_denied(self):
        r = self.r2_fixture()
        previous=r.external().epoch
        expected=r.quarantine()
        r.reconcile_epoch()
        with self.assertRaises(AuthorityDenied):
            r.activate(previous)
        self.assertEqual(r.external().phase,"quarantine")
        r.activate(expected)
        self.assertEqual(r.guard().epoch,expected)

    def test_f02_concurrent_mutation_and_quarantine_are_serialized(self):
        from copy import copy
        from threading import Barrier
        r = self.r2_fixture()
        other = copy(r)
        other.primary = self.open("postgres")
        other.authority = Session("postgres",AUTHORITY_NAME,AUTHORITY_PASSWORD)
        self.sessions.append(other.authority)
        barrier=Barrier(2,timeout=10)
        def mutate():
            barrier.wait()
            try:
                r.mutate("race1")
                return "committed"
            except AuthorityDenied:
                return "denied"
        def quarantine():
            barrier.wait()
            return other.quarantine()
        with ThreadPoolExecutor(max_workers=2) as pool:
            m=pool.submit(mutate)
            q=pool.submit(quarantine)
            outcome=m.result(timeout=25)
            epoch=q.result(timeout=25)
        self.assertEqual(r.external().phase,"quarantine")
        self.assertEqual(r.external().epoch,epoch)
        self.assertEqual(r.external().audit_sequence,1 if outcome=="committed" else 0)
        with self.assertRaises(AuthorityDenied):
            r.mutate("after_fence")
        other.reconcile_epoch()
        other.activate(epoch)
        self.assertEqual(other.guard().phase,"active")

    def r2_resume(self,r):
        authority=Session("postgres",AUTHORITY_NAME,AUTHORITY_PASSWORD)
        self.sessions.append(authority)
        return R2Proof.resume(self.admin,authority,r.local,r.deployment,r.public,r.signer)

    def test_f02_receipt_floor_survives_reconstruction_and_old_head_replay(self):
        r=self.r2_fixture()
        r.mutate("event1")
        restarted=self.r2_resume(r)
        self.assertEqual(restarted.guard().audit_sequence,1)
        self.assertEqual(restarted.witness.read()[0],2)
        r.authority.query("DELETE FROM anchor.receipt WHERE revision=2")
        r.authority.query("UPDATE anchor.head SET audit_seq=0,digest=repeat('0',64)")
        self.admin.query("TRUNCATE r2.effect,r2.outbox")
        with self.assertRaises(AuthorityDenied):
            self.r2_resume(r)
        with self.assertRaises(AuthorityDenied):
            restarted.guard()

    def test_f02_missing_or_corrupted_witness_denies_restart(self):
        r=self.r2_fixture()
        r.witness.path.unlink()
        with self.assertRaises(AuthorityDenied):
            self.r2_resume(r)
        r.witness.path.write_bytes(b"not sqlite")
        with self.assertRaises(AuthorityDenied):
            self.r2_resume(r)

    def test_f02_witness_first_interrupted_authority_commit_blocks_restart(self):
        r=self.r2_fixture()
        class Interrupted:
            def query(self,sql):
                if sql=="COMMIT":
                    r_original.query("ROLLBACK")
                    raise RuntimeError("simulated interrupted commit")
                return r_original.query(sql)
        r_original=r.authority
        r.authority=Interrupted()
        with self.assertRaises(AuthorityDenied):
            r.quarantine()
        r.authority=r_original
        self.assertEqual(r.witness.read()[0],2)
        self.assertEqual(r.authority.query("SELECT max(revision) FROM anchor.receipt"),["1"])
        with self.assertRaises(AuthorityDenied):
            self.r2_resume(r)
        with self.assertRaises(AuthorityDenied):
            r.guard()

    def test_f02_interrupted_epoch_reconciliation_can_resume_under_quarantine(self):
        r=self.r2_fixture()
        epoch=r.quarantine()
        # Simulate committed primary epoch update before local journal advance.
        self.admin.query("BEGIN")
        self.admin.query(f"UPDATE r2.epoch SET value='{epoch}'")
        self.admin.query(f"UPDATE auth.epoch SET value='{epoch}'")
        self.admin.query("COMMIT")
        restarted=self.r2_resume(r)
        with self.assertRaises(AuthorityDenied):
            restarted.guard()
        restarted.reconcile_epoch()
        restarted.activate(epoch)
        self.assertEqual(restarted.guard().epoch,epoch)

    def test_f02_actor_read_requires_live_fence_and_matching_epoch(self):
        r=self.r2_fixture()
        tokens={a:secrets.token_hex(32) for a in ("alice","charlie","bob")}
        def read():
            return r.fenced_read(tokens,Session,tokens["alice"],"A","1","list_items")
        self.assertEqual(read(),["A1"])
        epoch=r.quarantine()
        with self.assertRaises(AuthorityDenied):
            read()
        r.reconcile_epoch()
        r.activate(epoch)
        self.assertEqual(read(),["A1"])
        self.admin.query("UPDATE auth.epoch SET value=gen_random_uuid()")
        with self.assertRaises(AuthorityDenied):
            read()

    def test_f02_witness_identity_and_compare_append_are_pinned(self):
        from receipt_floor import ReceiptFloor
        r=self.r2_fixture()
        floor=r.witness.read()
        wrong=ReceiptFloor(r.witness.path,str(uuid.uuid4()),r.public)
        with self.assertRaises(ValueError):
            wrong.read()
        r.mutate("event1")
        with self.assertRaises(ValueError):
            r.witness.append(floor,[(2,"a"*64)])
        self.assertEqual(r.witness.read()[0],2)

    def test_f02_retained_quarantine_commit_repaired_without_floor_reset(self):
        r=self.r2_fixture()
        original=r.authority
        class Interrupted:
            def query(self,sql):
                if sql=="COMMIT":
                    original.query("ROLLBACK")
                    raise RuntimeError("simulated interrupted commit")
                return original.query(sql)
        r.authority=Interrupted()
        with self.assertRaises(AuthorityDenied):
            r.quarantine()
        r.authority=original
        retained=r.witness.read()
        with self.assertRaises(AuthorityDenied):
            r.recover_quarantine_receipt("a"*64)
        head=r.recover_quarantine_receipt(retained[1])
        self.assertEqual(head.phase,"quarantine")
        self.assertEqual(r.witness.read(),retained)
        with self.assertRaises(AuthorityDenied):
            r.guard()
        restarted=self.r2_resume(r)
        restarted.reconcile_epoch()
        restarted.activate(head.epoch)
        self.assertEqual(restarted.guard().sequence,2)

    def test_f02_retained_receipt_tamper_blocks_repair(self):
        r=self.r2_fixture()
        original=r.authority
        class Interrupted:
            def query(self,sql):
                if sql=="COMMIT":
                    original.query("ROLLBACK")
                    raise RuntimeError("interrupted")
                return original.query(sql)
        r.authority=Interrupted()
        with self.assertRaises(AuthorityDenied):
            r.quarantine()
        r.authority=original
        expected=r.witness.read()
        db=sqlite3.connect(r.witness.path)
        try:
            db.execute("UPDATE floor SET signature=zeroblob(64) WHERE revision=2")
            db.commit()
        finally:
            db.close()
        with self.assertRaises(AuthorityDenied):
            r.recover_quarantine_receipt(expected[1])

    def test_f02_unanchored_mutation_cannot_be_repaired_as_quarantine(self):
        r=self.r2_fixture()
        original=r.authority
        class Interrupted:
            def query(self,sql):
                if sql=="COMMIT":
                    original.query("ROLLBACK")
                    raise RuntimeError("interrupted")
                return original.query(sql)
        r.authority=Interrupted()
        with self.assertRaises(AuthorityDenied):
            r.mutate("event1")
        r.authority=original
        with self.assertRaises(AuthorityDenied):
            r.recover_quarantine_receipt(r.witness.read()[1])
        with self.assertRaises(AuthorityDenied):
            r.guard()

    def test_f03_rotation_certificate_requires_both_keys_and_current_floor(self):
        import hashlib
        from authority_receipt import TestSigner, canonical, verify_rotation, ROTATION_DOMAIN
        r=self.r2_fixture()
        with tempfile.TemporaryDirectory() as d:
            replacement=TestSigner(Path(d))
            floor=r.witness.read()
            raw=canonical({"version":1,"deployment":r.deployment,"generation":2,
                "revision":floor[0],"receipt_digest":floor[1],
                "old_fingerprint":hashlib.sha256(r.public).hexdigest(),
                "new_fingerprint":hashlib.sha256(replacement.public).hexdigest()})
            old=r.signer.sign(raw,ROTATION_DOMAIN)
            new=replacement.sign(raw,ROTATION_DOMAIN)
            self.assertEqual(verify_rotation(raw,old,new,r.public,replacement.public,r.deployment,1,floor),2)
            for args in ((old,b"0"*64,r.public,replacement.public,r.deployment,1,floor),
                         (old,new,r.public,replacement.public,r.deployment,2,floor),
                         (old,new,r.public,replacement.public,r.deployment,1,(2,"a"*64)),
                         (old,new,r.public,replacement.public,str(uuid.uuid4()),1,floor)):
                with self.assertRaises(Exception):
                    verify_rotation(raw,*args)
            # Ordinary receipt signatures cannot authorize rotation.
            with self.assertRaises(Exception):
                verify_rotation(raw,r.signer.sign(raw),new,r.public,replacement.public,r.deployment,1,floor)

    def oidc_fixture(self,entitlement=None,authority=None,mutation_claim=None):
        r=authority if authority is not None else self.r2_fixture()
        now=[1800000000]
        idp=TestIdP(r.local.parent,"key1")
        issuer="https://idp.example.invalid/realms/proof"
        verifier=OIDCVerifier(issuer,"cephas-crm-proof",lambda:now[0])
        verifier.install_keys(1,{"keys":[idp.jwk]},60)
        principals={(issuer,"subject-alice"):"alice",(issuer,"subject-charlie"):"charlie",
                    (issuer,"subject-bob"):"bob"}
        tokens={a:secrets.token_hex(32) for a in ("alice","charlie","bob")}
        gate=SessionGate(verifier,principals,tokens,r,Session,exchange=idp.exchange,entitlement=entitlement,mutation_claim=mutation_claim)
        def claims(expected_nonce,**changes):
            value={"iss":issuer,"aud":"cephas-crm-proof","sub":"subject-alice",
                   "nonce":expected_nonce,"iat":now[0],"exp":now[0]+120,"auth_time":now[0],
                   "acr":"urn:cephas:proof:mfa"}
            value.update(changes)
            return value
        return r,now,idp,verifier,gate,claims

    def test_f05_signed_identity_maps_immutable_subject_and_fenced_scope(self):
        r,now,idp,verifier,gate,claims=self.oidc_fixture()
        state,nonce=gate.begin()
        session=gate.complete(state,idp.token(claims(nonce,email="bob@example.invalid",
                                                    tenant="B",role="admin")))
        self.assertEqual(gate.execute(session,"A","1","list_items"),["A1"])
        with self.assertRaises(Denied):
            gate.execute(session,"B","1","list_items")
        gate.logout(session)
        with self.assertRaises(Denied):
            gate.execute(session,"A","1","list_items")

    def test_f05_invalid_issuer_audience_nonce_time_and_subject_rejected(self):
        r,now,idp,verifier,gate,claims=self.oidc_fixture()
        for change in ({"iss":"https://foreign.invalid"},{"aud":"wrong"},{"azp":"wrong"},
                       {"nonce":"wrong"},{"exp":now[0]},{"iat":now[0]+1},
                       {"nbf":now[0]+1},{"sub":"unregistered"}):
            state,nonce=gate.begin()
            with self.assertRaises(Denied):
                gate.complete(state,idp.token(claims(nonce,**change)))
            with self.assertRaises(Denied):
                gate.complete(state,idp.token(claims(nonce)))

    def test_f05_invalid_signature_algorithm_and_token_key_rejected(self):
        r,now,idp,verifier,gate,claims=self.oidc_fixture()
        for header in ({"alg":"none","kid":"key1"},{"alg":"HS256","kid":"key1"},
                       {"alg":"RS256","kid":"unknown"},{"alg":"RS256","kid":"key1","jku":"https://foreign.invalid"}):
            state,nonce=gate.begin()
            with self.assertRaises(Denied):
                gate.complete(state,idp.token(claims(nonce),header))
        state,nonce=gate.begin()
        token=idp.token(claims(nonce))
        parts=token.split(".")
        parts[2]=("A" if parts[2][0]!="A" else "B")+parts[2][1:]
        with self.assertRaises(Denied):
            gate.complete(state,".".join(parts))

    def test_f05_key_rotation_stale_cache_and_clock_rollback_denied(self):
        r,now,idp,verifier,gate,claims=self.oidc_fixture()
        state,nonce=gate.begin()
        old=gate.complete(state,idp.token(claims(nonce)))
        new=TestIdP(r.local.parent,"key2")
        verifier.install_keys(2,{"keys":[new.jwk]},60)
        with self.assertRaises(Denied):
            gate.execute(old,"A","1","list_items")
        with self.assertRaises(Denied):
            verifier.install_keys(2,{"keys":[idp.jwk]},60)
        state,nonce=gate.begin()
        current=gate.complete(state,new.token(claims(nonce)))
        self.assertEqual(gate.execute(current,"A","1","list_items"),["A1"])
        now[0]+=60
        with self.assertRaises(Denied):
            gate.execute(current,"A","1","list_items")
        now[0]-=1
        with self.assertRaises(Denied):
            verifier.install_keys(3,{"keys":[new.jwk]},60)

    def test_f05_mfa_and_one_time_callback_state(self):
        r,now,idp,verifier,gate,claims=self.oidc_fixture()
        state,nonce=gate.begin()
        token=idp.token(claims(nonce,acr="urn:cephas:proof:password"))
        session=gate.complete(state,token)
        with self.assertRaises(Denied):
            gate.complete(state,token)
        self.assertEqual(gate.execute(session,"A","1","list_items"),["A1"])
        with self.assertRaises(Denied):
            gate.execute(session,"A","1","list_notes")

    def test_f05_membership_revocation_blocks_existing_session_and_quarantine(self):
        r,now,idp,verifier,gate,claims=self.oidc_fixture()
        state,nonce=gate.begin()
        session=gate.complete(state,idp.token(claims(nonce)))
        self.assertEqual(gate.execute(session,"A","1","list_notes"),["note-A1"])
        self.admin.query("UPDATE auth.membership SET active=false,revision=revision+1 WHERE principal='alice' AND tenant='A' AND bu='1'")
        try:
            with self.assertRaises(Denied):
                gate.execute(session,"A","1","list_items")
        finally:
            self.admin.query("UPDATE auth.membership SET active=true,revision=revision+1 WHERE principal='alice' AND tenant='A' AND bu='1'")
        r.quarantine()
        with self.assertRaises(Denied):
            gate.execute(session,"A","1","list_items")

    def test_f05_pkce_code_callback_binds_browser_and_consumes_code(self):
        r,now,idp,verifier,gate,claims=self.oidc_fixture()
        browser=secrets.token_hex(32)
        request=gate.begin_code(browser)
        self.assertEqual(request["code_challenge_method"],"S256")
        self.assertNotIn("code_verifier",request)
        code=idp.authorize(request,claims(request["nonce"]))
        session=gate.complete_code(request["state"],code,browser,verifier.issuer)
        self.assertEqual(gate.execute(session,"A","1","list_items"),["A1"])
        with self.assertRaises(Denied):
            gate.complete_code(request["state"],code,browser,verifier.issuer)
        request2=gate.begin_code(browser)
        with self.assertRaises(Denied):
            gate.complete_code(request2["state"],code,browser,verifier.issuer)

    def test_f05_pkce_wrong_browser_issuer_and_verifier_denied(self):
        r,now,idp,verifier,gate,claims=self.oidc_fixture()
        browser=secrets.token_hex(32)
        for actual_browser,issuer in ((secrets.token_hex(32),verifier.issuer),
                                      (browser,"https://foreign.invalid")):
            request=gate.begin_code(browser)
            code=idp.authorize(request,claims(request["nonce"]))
            with self.assertRaises(Denied):
                gate.complete_code(request["state"],code,actual_browser,issuer)
            with self.assertRaises(Denied):
                gate.complete_code(request["state"],code,browser,verifier.issuer)
        request=gate.begin_code(browser)
        code=idp.authorize(request,claims(request["nonce"]))
        with self.assertRaises(Denied):
            idp.exchange(code,"wrong-verifier",request["redirect_uri"],request["client_id"])
        with self.assertRaises(Denied):
            gate.complete_code(request["state"],code,browser,verifier.issuer)

    def test_f05_expired_callback_and_idle_session_denied(self):
        r,now,idp,verifier,gate,claims=self.oidc_fixture()
        browser=secrets.token_hex(32)
        pending=gate.begin_code(browser)
        code=idp.authorize(pending,claims(pending["nonce"]))
        now[0]+=60
        verifier.install_keys(2,{"keys":[idp.jwk]},300)
        with self.assertRaises(Denied):
            gate.complete_code(pending["state"],code,browser,verifier.issuer)
        pending=gate.begin_code(browser)
        code=idp.authorize(pending,claims(pending["nonce"]))
        session=gate.complete_code(pending["state"],code,browser,verifier.issuer)
        now[0]+=29
        self.assertEqual(gate.execute(session,"A","1","list_items"),["A1"])
        now[0]+=30
        with self.assertRaises(Denied):
            gate.execute(session,"A","1","list_items")

    def test_f05_session_absolute_deadline_not_extended_by_activity(self):
        r,now,idp,verifier,gate,claims=self.oidc_fixture()
        verifier.install_keys(2,{"keys":[idp.jwk]},300)
        browser=secrets.token_hex(32)
        pending=gate.begin_code(browser)
        code=idp.authorize(pending,claims(pending["nonce"]))
        session=gate.complete_code(pending["state"],code,browser,verifier.issuer)
        for _ in range(3):
            now[0]+=19
            self.assertEqual(gate.execute(session,"A","1","list_items"),["A1"])
        now[0]+=3
        with self.assertRaises(Denied):
            gate.execute(session,"A","1","list_items")

    def licensed_fixture(self,profile="full"):
        directory=tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path=Path(directory.name)
        helper=ROOT.parent/"universal_licence"/"read_fixture.mjs"
        subprocess.run(["node",str(helper),"init",str(path),"1800000000000",profile],
                       check=True,capture_output=True,timeout=15)
        r,now,idp,verifier,gate,claims=self.oidc_fixture(ReadEntitlement(path))
        def login(subject="subject-alice"):
            state,nonce=gate.begin()
            return gate.complete(state,idp.token(claims(nonce,sub=subject)))
        def revoke():
            subprocess.run(["node",str(helper),"revoke",str(path),str(now[0]*1000)],
                           check=True,capture_output=True,timeout=15)
        return r,now,gate,login,revoke,path

    def test_f04_signed_entitlements_gate_authenticated_reads_and_quota(self):
        r,now,gate,login,revoke,path=self.licensed_fixture()
        session=login()
        self.assertEqual(gate.execute(session,"A","1","list_items"),["A1"])
        self.assertEqual(gate.execute(session,"A","1","list_notes"),["note-A1"])
        with self.assertRaises(Denied):
            gate.execute(session,"A","1","list_items")
        db=sqlite3.connect(path/"state.sqlite")
        try:
            self.assertEqual(db.execute("SELECT count(*) FROM effects WHERE quota='apiCalls'").fetchone(),(2,))
        finally:
            db.close()

    def test_f04_missing_module_feature_and_zero_quota_deny_reads(self):
        for profile,operation in (("no_notes","list_notes"),("no_api","list_items"),("zero","list_items")):
            r,now,gate,login,revoke,path=self.licensed_fixture(profile)
            with self.assertRaises(Denied):
                gate.execute(login(),"A","1",operation)
            db=sqlite3.connect(path/"state.sqlite")
            try:
                self.assertEqual(db.execute("SELECT count(*) FROM effects").fetchone(),(0,))
            finally:
                db.close()

    def test_f04_licensed_deployment_scope_not_inferred_from_identity(self):
        r,now,gate,login,revoke,path=self.licensed_fixture()
        # Bob is authorized by the underlying broker, but belongs to a
        # different synthetic customer not entitled by this installation.
        with self.assertRaises(Denied):
            gate.execute(login("subject-bob"),"B","1","list_items")
        self.assertEqual(gate.execute(login(),"A","1","list_items"),["A1"])

    def test_f04_revocation_and_missing_state_deny_existing_sessions(self):
        r,now,gate,login,revoke,path=self.licensed_fixture()
        session=login()
        self.assertEqual(gate.execute(session,"A","1","list_items"),["A1"])
        revoke()
        with self.assertRaises(Denied):
            gate.execute(session,"A","1","list_items")
        (path/"state.sqlite").unlink()
        with self.assertRaises(Denied):
            gate.execute(session,"A","1","list_items")

    def test_f04_revocation_during_read_suppresses_buffered_result(self):
        r,now,gate,login,revoke,path=self.licensed_fixture()
        original=r.fenced_read
        def revoked(*args):
            rows=original(*args)
            revoke()
            return rows
        r.fenced_read=revoked
        with self.assertRaises(Denied):
            gate.execute(login(),"A","1","list_items")
        db=sqlite3.connect(path/"state.sqlite")
        try:
            self.assertEqual(db.execute("SELECT count(*) FROM effects").fetchone(),(1,))
        finally:
            db.close()

    def mutation_fixture(self,profile="full",install=True):
        directory=tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path=Path(directory.name)
        helper=ROOT.parent/"universal_licence"/"read_fixture.mjs"
        subprocess.run(["node",str(helper),"init",str(path),str(time.time_ns()//1000000),profile],
                       check=True,capture_output=True,timeout=15)
        self.admin.query("TRUNCATE entproof.audit,entproof.contact,entproof.grant_state")
        epoch=self.actor_epoch()
        def claim(mode="initial"):
            if mode=="import_revoked":
                subprocess.run(["node",str(helper),"revoke",str(path),str(time.time_ns()//1000000)],
                               check=True,capture_output=True,timeout=15)
                return None
            result=subprocess.run(["node",str(ROOT.parent/"universal_licence"/"mutation_claim.mjs"),str(path),mode],
                                  capture_output=True,text=True,timeout=10)
            if result.returncode:
                raise Denied("grant denied")
            c=json.loads(result.stdout)
            self.assertEqual(set(c),{"licence","snapshot","cap","expiry"})
            for k in ("licence","snapshot"):
                self.assertRegex(c[k],r"^[0-9a-f]{64}$")
            self.assertIs(type(c["cap"]),int)
            self.assertIs(type(c["expiry"]),int)
            self.assertGreaterEqual(c["cap"],0)
            return c
        if install:
            c=claim()
            self.admin.query(f"INSERT INTO entproof.grant_state VALUES(true,'{c['licence']}','{c['snapshot']}','{epoch}',to_timestamp({c['expiry']}/1000.0),{c['cap']},0,true)")
        return epoch,claim

    def mutation_session(self,epoch,role="proof_alice_a1"):
        s=self.open(role)
        self.begin(s)
        s.query(f"SELECT auth.bind_self('A','1','{epoch}')")
        return s

    def mutation_counts(self):
        return self.admin.query("SELECT (SELECT count(*) FROM entproof.contact),(SELECT count(*) FROM entproof.audit),(SELECT used FROM entproof.grant_state)")

    def test_f04_atomic_contact_quota_audit_and_rollback(self):
        epoch,claim=self.mutation_fixture()
        s=self.mutation_session(epoch)
        self.assertEqual(s.query(f"SELECT entproof.create_contact('r1','c1','{epoch}')"),["applied"])
        s.query("ROLLBACK")
        self.assertEqual(self.mutation_counts(),["0|0|0"])
        s=self.mutation_session(epoch)
        self.assertEqual(s.query(f"SELECT entproof.create_contact('r1','c1','{epoch}')"),["applied"])
        s.query("COMMIT")
        self.assertEqual(self.mutation_counts(),["1|1|1"])

    def test_f04_mutation_idempotency_actor_and_request_binding(self):
        epoch,claim=self.mutation_fixture()
        s=self.mutation_session(epoch)
        s.query(f"SELECT entproof.create_contact('r1','c1','{epoch}')")
        s.query("COMMIT")
        s=self.mutation_session(epoch)
        self.assertEqual(s.query(f"SELECT entproof.create_contact('r1','c1','{epoch}')"),["duplicate"])
        s.query(f"SELECT entproof.create_contact('r1','c2','{epoch}')","42501")
        s.query("ROLLBACK")
        other=self.mutation_session(epoch,"proof_charlie_a1")
        other.query(f"SELECT entproof.create_contact('r1','c1','{epoch}')","42501")
        other.query("ROLLBACK")
        self.assertEqual(self.mutation_counts(),["1|1|1"])

    def test_f04_concurrent_postgres_mutations_cannot_overspend(self):
        from threading import Barrier
        epoch,claim=self.mutation_fixture()
        barrier=Barrier(2,timeout=10)
        def write(role,key):
            s=Session(role)
            try:
                self.begin(s)
                s.query(f"SELECT auth.bind_self('A','1','{epoch}')")
                barrier.wait()
                try:
                    s.query(f"SELECT entproof.create_contact('{key}','{key}','{epoch}')")
                    s.query("COMMIT")
                    return "applied"
                except AssertionError as exc:
                    if "received 42501" not in str(exc):
                        raise
                    s.query("ROLLBACK")
                    return "denied"
            finally:
                s.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures=[pool.submit(write,role,key) for role,key in
                     (("proof_alice_a1","a"),("proof_charlie_a1","b"))]
            self.assertEqual(sorted(x.result(timeout=20) for x in futures),["applied","denied"])
        self.assertEqual(self.mutation_counts(),["1|1|1"])

    def test_f04_mutation_missing_capability_zero_quota_and_revocation(self):
        epoch,claim=self.mutation_fixture("no_contact",install=False)
        with self.assertRaises(Denied):
            claim()
        s=self.mutation_session(epoch)
        s.query(f"SELECT entproof.create_contact('r1','c1','{epoch}')","42501")
        s.query("ROLLBACK")
        epoch,claim=self.mutation_fixture("zero_tx")
        s=self.mutation_session(epoch)
        s.query(f"SELECT entproof.create_contact('r1','c1','{epoch}')","42501")
        s.query("ROLLBACK")
        self.assertEqual(self.mutation_counts(),["0|0|0"])
        epoch,claim=self.mutation_fixture()
        with self.assertRaises(Denied):
            claim("revoked")
        # Explicit trusted operator disables installed grant. Automatic signed
        # snapshot import into this PostgreSQL grant is not implemented.
        self.admin.query("UPDATE entproof.grant_state SET enabled=false")
        s=self.mutation_session(epoch)
        s.query(f"SELECT entproof.create_contact('r1','c1','{epoch}')","42501")
        s.query("ROLLBACK")
        self.assertEqual(self.mutation_counts(),["0|0|0"])

    def test_f04_mutation_direct_access_expiry_and_epoch_denied(self):
        epoch,claim=self.mutation_fixture()
        s=self.open("proof_alice_a1")
        s.query("UPDATE entproof.grant_state SET cap=100","42501")
        s.query("INSERT INTO entproof.contact VALUES('A','1','bypass')","42501")
        s.query("DELETE FROM entproof.audit","42501")
        s.query(f"SELECT entproof.create_contact('r1','c1','{epoch}')","42501")
        bob=self.open("proof_bob_b1")
        bob.query(f"SELECT entproof.create_contact('r1','c1','{epoch}')","42501")
        s=self.mutation_session(epoch)
        s.query(f"SELECT entproof.create_contact('r1','c1','{uuid.uuid4()}')","42501")
        s.query("ROLLBACK")
        self.admin.query("UPDATE entproof.grant_state SET expires=clock_timestamp()-interval '1 second'")
        s=self.mutation_session(epoch)
        s.query(f"SELECT entproof.create_contact('r1','c1','{epoch}')","42501")
        s.query("ROLLBACK")
        self.assertEqual(self.mutation_counts(),["0|0|0"])

    def integrated_fixture(self):
        r=self.r2_fixture(IntegratedMutationAuthority)
        epoch,claim=self.mutation_fixture()
        _,now,idp,verifier,gate,claims=self.oidc_fixture(authority=r,mutation_claim=claim)
        def login(subject="subject-alice",acr="urn:cephas:proof:mfa"):
            browser=secrets.token_hex(32)
            request=gate.begin_code(browser)
            code=idp.authorize(request,claims(request["nonce"],sub=subject,acr=acr))
            return gate.complete_code(request["state"],code,browser,verifier.issuer)
        return r,epoch,claim,gate,login

    def test_f04_integrated_authenticated_mutation_receipt_and_duplicate(self):
        r,epoch,claim,gate,login=self.integrated_fixture()
        session=login()
        self.assertEqual(gate.create_contact(session,"A","1","r1","c1"),"applied")
        head=r.guard()
        self.assertEqual(head.audit_sequence,1)
        self.assertEqual(r.witness.read()[0],2)
        self.assertEqual(gate.create_contact(session,"A","1","r1","c1"),"duplicate")
        self.assertEqual(r.guard(),head)
        self.assertEqual(self.mutation_counts(),["1|1|1"])
        with self.assertRaises(Denied):
            gate.create_contact(session,"A","1","r2","c2")

    def test_f04_integrated_scope_mfa_membership_and_quarantine(self):
        r,epoch,claim,gate,login=self.integrated_fixture()
        for session,tenant in ((login("subject-bob"),"B"),
                               (login(acr="urn:cephas:proof:password"),"A")):
            with self.assertRaises(Denied):
                gate.create_contact(session,tenant,"1","r1","c1")
        session=login()
        self.admin.query("UPDATE auth.membership SET active=false,revision=revision+1 WHERE principal='alice' AND tenant='A' AND bu='1'")
        try:
            with self.assertRaises(Denied):
                gate.create_contact(session,"A","1","r1","c1")
        finally:
            self.admin.query("UPDATE auth.membership SET active=true,revision=revision+1 WHERE principal='alice' AND tenant='A' AND bu='1'")
        r.quarantine()
        with self.assertRaises(Denied):
            gate.create_contact(session,"A","1","r1","c1")
        self.assertEqual(self.mutation_counts(),["0|0|0"])

    def test_f04_integrated_imported_revocation_denies_existing_session(self):
        r,epoch,claim,gate,login=self.integrated_fixture()
        session=login()
        claim("import_revoked")
        with self.assertRaises(Denied):
            gate.create_contact(session,"A","1","r1","c1")
        self.assertEqual(self.mutation_counts(),["0|0|0"])
        self.assertEqual(r.guard().audit_sequence,0)

    def test_f04_integrated_revocation_before_commit_rolls_back(self):
        r,epoch,claim,gate,login=self.integrated_fixture()
        calls=[]
        def during(mode):
            calls.append(mode)
            if len(calls)==2:
                claim("import_revoked")
            return claim(mode)
        gate._mutation_claim=during
        with self.assertRaises(Denied):
            gate.create_contact(login(),"A","1","r1","c1")
        self.assertEqual(calls,["current","current"])
        self.assertEqual(self.mutation_counts(),["0|0|0"])
        self.assertEqual(r.guard().audit_sequence,0)

    def test_f03_integrated_audit_rollback_detected_by_retained_checkpoint(self):
        r,epoch,claim,gate,login=self.integrated_fixture()
        session=login()
        gate.create_contact(session,"A","1","r1","c1")
        self.admin.query("TRUNCATE entproof.audit,entproof.contact")
        self.admin.query("UPDATE entproof.grant_state SET used=0")
        with self.assertRaises(AuthorityDenied):
            r.guard()
        with self.assertRaises(Denied):
            gate.create_contact(session,"A","1","r2","c2")
        self.assertEqual(r.external().audit_sequence,1)

    def test_f03_integrated_lost_anchor_commit_blocks_retry(self):
        r,epoch,claim,gate,login=self.integrated_fixture()
        session=login()
        original=r._append_receipt
        def interrupted(*args):
            raise RuntimeError("simulated anchor interruption")
        r._append_receipt=interrupted
        with self.assertRaises(Denied):
            gate.create_contact(session,"A","1","r1","c1")
        r._append_receipt=original
        self.assertEqual(self.mutation_counts(),["1|1|1"])
        self.assertEqual(r.external().audit_sequence,0)
        with self.assertRaises(Denied):
            gate.create_contact(session,"A","1","r1","c1")

    def integration_fixture(self):
        import hashlib
        import hmac
        r,epoch,claim,gate,login=self.integrated_fixture()
        sessions={"alice":login(),"charlie":login("subject-charlie")}
        ids={"hook1":Identity("webhook","alice","A","1",secrets.token_bytes(32)),
             "worker1":Identity("worker","charlie","A","1",secrets.token_bytes(32))}
        clock=[1800000000]
        journal=ReplayJournal(r.local.parent/"integration.sqlite",r.deployment)
        journal.initialize()
        def build(j=journal):
            return IntegrationBoundary(ids,r,gate,sessions.__getitem__,j,lambda:clock[0])
        def message(kid="hook1",body=canonical({"target":"contact1"}),**changes):
            i=ids[kid]
            p={"version":1,"kind":i.kind,"kid":kid,"audience":"cephas-crm-"+i.kind,
               "deployment":r.deployment,"epoch":epoch,"tenant":i.tenant,"bu":i.bu,
               "actor":i.actor,"operation":"create_contact","nonce":secrets.token_hex(32),
               "issued":clock[0],"expires":clock[0]+60,"body_sha256":hashlib.sha256(body).hexdigest()}
            p.update(changes)
            sig=hmac.new(i.key,DOMAIN+canonical(p),hashlib.sha256).hexdigest()
            return canonical({"payload":p,"signature":sig}),body
        return r,gate,sessions,clock,journal,build,message

    def test_f06_api_idempotency_and_request_body_binding(self):
        r,gate,sessions,clock,journal,build,message=self.integration_fixture()
        api=build()
        body=canonical({"target":"contact1"})
        self.assertEqual(api.api_create(sessions["alice"],"A","1","api1",body),"applied")
        self.assertEqual(api.api_create(sessions["alice"],"A","1","api1",body),"duplicate")
        for raw in (canonical({"target":"other"}),b'{"target":"contact1","target":"other"}'):
            with self.assertRaises(Denied):
                api.api_create(sessions["alice"],"A","1","api1",raw)
        self.assertEqual(self.mutation_counts(),["1|1|1"])

    def test_f06_webhook_signature_body_scope_and_replay(self):
        r,gate,sessions,clock,journal,build,message=self.integration_fixture()
        boundary=build()
        raw,body=message()
        bad=json.loads(raw)
        bad["signature"]="0"*64
        for env,data in ((canonical(bad),body),(raw,canonical({"target":"foreign"})),message(tenant="B")):
            with self.assertRaises(Denied):
                boundary.dispatch("webhook",env,data)
        self.assertEqual(self.mutation_counts(),["0|0|0"])
        self.assertEqual(boundary.dispatch("webhook",raw,body),"applied")
        # Reconstruct journal/adapter without initialization.
        restarted=build(ReplayJournal(journal.path,r.deployment))
        with self.assertRaises(Denied):
            restarted.dispatch("webhook",raw,body)
        self.assertEqual(self.mutation_counts(),["1|1|1"])

    def test_f06_worker_audience_and_live_actor_reauthorization(self):
        r,gate,sessions,clock,journal,build,message=self.integration_fixture()
        boundary=build()
        raw,body=message("worker1")
        with self.assertRaises(Denied):
            boundary.dispatch("webhook",raw,body)
        # A valid worker key cannot substitute a different signed actor/session.
        wrong,data=message("worker1",actor="alice")
        with self.assertRaises(Denied):
            boundary.dispatch("worker",wrong,data)
        original=sessions["charlie"]
        sessions["charlie"]=sessions["alice"]
        with self.assertRaises(Denied):
            boundary.dispatch("worker",raw,body)
        sessions["charlie"]=original
        with self.assertRaises(Denied):
            boundary.dispatch("worker",raw,body)
        self.admin.query("UPDATE auth.membership SET active=false,revision=revision+1 WHERE principal='charlie' AND tenant='A' AND bu='1'")
        try:
            raw,body=message("worker1")
            with self.assertRaises(Denied):
                boundary.dispatch("worker",raw,body)
        finally:
            self.admin.query("UPDATE auth.membership SET active=true,revision=revision+1 WHERE principal='charlie' AND tenant='A' AND bu='1'")
        self.assertEqual(self.mutation_counts(),["0|0|0"])
        self.assertEqual(boundary.dispatch("worker",*message("worker1")),"applied")

    def test_f06_message_deadline_deployment_epoch_and_operation_denied(self):
        r,gate,sessions,clock,journal,build,message=self.integration_fixture()
        boundary=build()
        for change in ({"expires":clock[0]},{"issued":clock[0]+1},
                       {"expires":clock[0]+61},{"deployment":str(uuid.uuid4())},
                       {"epoch":str(uuid.uuid4())},{"operation":"delete_contact"},
                       {"audience":"cephas-crm-worker"}):
            with self.assertRaises(Denied):
                boundary.dispatch("webhook",*message(**change))
        self.assertEqual(self.mutation_counts(),["0|0|0"])
        r.quarantine()
        with self.assertRaises(Denied):
            boundary.dispatch("webhook",*message())

    def test_f06_durable_nonce_contention_and_missing_journal(self):
        r,gate,sessions,clock,journal,build,message=self.integration_fixture()
        def consume():
            try:
                ReplayJournal(journal.path,r.deployment).consume("worker","worker1","a"*32,"b"*64)
                return "accepted"
            except Denied:
                return "denied"
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs=[pool.submit(consume) for _ in range(2)]
            self.assertEqual(sorted(j.result(timeout=10) for j in jobs),["accepted","denied"])
        journal.path.unlink()
        with self.assertRaises(Denied):
            build().dispatch("webhook",*message())
        self.assertEqual(self.mutation_counts(),["0|0|0"])

    def test_f06_egress_policy_rejects_private_mixed_and_unapproved_targets(self):
        url="https://api.example.com/v1/messages"
        public=["8.8.8.8"]
        self.assertEqual(approved_destination(url,url,public,public,True),("8.8.8.8",))
        for target,ips,allowed,enabled in (
                (url,public,public,False),(url,["127.0.0.1"],["127.0.0.1"],True),
                (url,["169.254.169.254"],["169.254.169.254"],True),
                (url,["::ffff:8.8.8.8"],["::ffff:8.8.8.8"],True),
                (url,["8.8.8.8","10.0.0.1"],["8.8.8.8","10.0.0.1"],True),
                (url,["1.1.1.1"],public,True),(url+"/redirect",public,public,True),
                ("https://user@api.example.com/v1/messages",public,public,True)):
            with self.assertRaises(Denied):
                approved_destination(target,url,ips,allowed,enabled)

    def test_f06_ai_default_deny_and_no_record_or_tool_payload(self):
        with self.assertRaises(Denied):
            ai_payload({"record_count":1})
        for metadata in ({"record_count":1,"record":"private"},
                         {"record_count":1,"tool":"create_contact"},
                         {"record_count":True}):
            with self.assertRaises(Denied):
                ai_payload(metadata,True)
        self.assertEqual(ai_payload({"record_count":1},True),b'{"record_count":1}')

    def delegation_fixture(self):
        r,epoch,claim,gate,login=self.integrated_fixture()
        clock=[1800000000]
        journal=JobJournal(r.local.parent/"jobs.sqlite",r.deployment)
        journal.initialize()
        approval_key,worker_key=secrets.token_bytes(32),secrets.token_bytes(32)
        def build(j=journal):
            return DelegationBoundary(r,gate,Session,claim,j,lambda:clock[0],approval_key,worker_key)
        def envelope(job,digest,**changes):
            p={"version":1,"worker":"worker1","job":job,"approval_sha256":digest,
               "issued":clock[0],"expires":clock[0]+30,"deployment":r.deployment}
            p.update(changes)
            return signed(worker_key,WORKLOAD,p)
        return r,gate,login,clock,journal,build,envelope

    def test_f06_approved_job_executes_without_retaining_user_session(self):
        r,gate,login,clock,journal,build,envelope=self.delegation_fixture()
        service=build()
        session=login()
        job,digest=service.approve(session,"A","1",canonical({"target":"approved1"}))
        gate.logout(session)
        self.assertEqual(build(JobJournal(journal.path,r.deployment)).execute(envelope(job,digest)),"applied")
        with self.assertRaises(Denied):
            service.execute(envelope(job,digest))
        self.assertEqual(self.mutation_counts(),["1|1|1"])
        self.assertEqual(r.guard().audit_sequence,1)

    def test_f06_job_requires_explicit_mfa_approval_and_exact_workload(self):
        r,gate,login,clock,journal,build,envelope=self.delegation_fixture()
        service=build()
        body=canonical({"target":"approved1"})
        with self.assertRaises(Denied):
            service.approve(login(acr="urn:cephas:proof:password"),"A","1",body)
        with self.assertRaises(Denied):
            service.approve(login("subject-bob"),"B","1",body)
        job,digest=service.approve(login(),"A","1",body)
        raw=envelope(job,digest)
        bad=json.loads(raw)
        bad["signature"]="0"*64
        for attempt in (canonical(bad),envelope(job,"0"*64),
                        envelope(job,digest,worker="other"),
                        envelope(job,digest,deployment=str(uuid.uuid4()))):
            with self.assertRaises(Denied):
                service.execute(attempt)
        self.assertEqual(self.mutation_counts(),["0|0|0"])
        self.assertEqual(service.execute(raw),"applied")

    def test_f06_job_cancellation_actor_and_replay(self):
        r,gate,login,clock,journal,build,envelope=self.delegation_fixture()
        service=build()
        alice=login()
        job,digest=service.approve(alice,"A","1",canonical({"target":"approved1"}))
        with self.assertRaises(Denied):
            service.cancel(login("subject-charlie"),job)
        service.cancel(alice,job)
        with self.assertRaises(Denied):
            service.execute(envelope(job,digest))
        with self.assertRaises(Denied):
            service.cancel(alice,job)
        self.assertEqual(self.mutation_counts(),["0|0|0"])

    def test_f06_job_reactivated_membership_invalidates_old_approval(self):
        r,gate,login,clock,journal,build,envelope=self.delegation_fixture()
        service=build()
        job,digest=service.approve(login(),"A","1",canonical({"target":"approved1"}))
        self.admin.query("UPDATE auth.membership SET active=false,revision=revision+1 WHERE principal='alice' AND tenant='A' AND bu='1'")
        try:
            with self.assertRaises(Denied):
                service.execute(envelope(job,digest))
        finally:
            self.admin.query("UPDATE auth.membership SET active=true,revision=revision+1 WHERE principal='alice' AND tenant='A' AND bu='1'")
        with self.assertRaises(Denied):
            service.execute(envelope(job,digest))
        self.assertEqual(self.mutation_counts(),["0|0|0"])

    def test_f06_job_tamper_expiry_and_clock_rollback(self):
        r,gate,login,clock,journal,build,envelope=self.delegation_fixture()
        service=build()
        job,digest=service.approve(login(),"A","1",canonical({"target":"approved1"}))
        db=sqlite3.connect(journal.path)
        try:
            db.execute("UPDATE jobs SET body=? WHERE id=?",(canonical({"target":"other"}),job))
            db.commit()
            with self.assertRaises(Denied):
                service.execute(envelope(job,digest))
            db.execute("UPDATE jobs SET body=? WHERE id=?",(canonical({"target":"approved1"}),job))
            db.commit()
        finally:
            db.close()
        clock[0]+=60
        with self.assertRaises(Denied):
            service.execute(envelope(job,digest))
        clock[0]-=60
        with self.assertRaises(Denied):
            service.execute(envelope(job,digest))
        self.assertEqual(self.mutation_counts(),["0|0|0"])

    def test_f06_job_claim_is_single_winner_and_running_not_retried(self):
        r,gate,login,clock,journal,build,envelope=self.delegation_fixture()
        service=build()
        job,digest=service.approve(login(),"A","1",canonical({"target":"approved1"}))
        approval,body=journal.pending(job,clock[0])
        def claim():
            try:
                JobJournal(journal.path,r.deployment).claim(job,approval,body,clock[0])
                return "won"
            except Denied:
                return "denied"
        with ThreadPoolExecutor(max_workers=2) as pool:
            tasks=[pool.submit(claim) for _ in range(2)]
            self.assertEqual(sorted(x.result(timeout=10) for x in tasks),["denied","won"])
        with self.assertRaises(Denied):
            build().execute(envelope(job,digest))
        self.assertEqual(self.mutation_counts(),["0|0|0"])

    def test_f06_job_anchor_failure_is_uncertain_and_never_retried(self):
        r,gate,login,clock,journal,build,envelope=self.delegation_fixture()
        service=build()
        job,digest=service.approve(login(),"A","1",canonical({"target":"approved1"}))
        original=r._append_receipt
        def interrupted(*args):
            raise RuntimeError("simulated anchor failure")
        r._append_receipt=interrupted
        try:
            with self.assertRaises(Denied):
                service.execute(envelope(job,digest))
        finally:
            r._append_receipt=original
        db=sqlite3.connect(journal.path)
        try:
            self.assertEqual(db.execute("SELECT state FROM jobs WHERE id=?",(job,)).fetchone(),("uncertain",))
        finally:
            db.close()
        self.assertEqual(self.mutation_counts(),["1|1|1"])
        with self.assertRaises(Denied):
            build().execute(envelope(job,digest))

    def test_f06_ai_context_record_scope_and_signed_entitlement(self):
        r,now,gate,login,revoke,path=self.licensed_fixture("ai")
        self.assertEqual(gate.ai_context(login(),"A","1"),{"record_count":1})
        # Charlie has ordinary same-scope read access but no AI record grant.
        self.assertEqual(gate.ai_context(login("subject-charlie"),"A","1"),{"record_count":0})
        with self.assertRaises(Denied):
            gate.ai_context(login("subject-bob"),"B","1")
        with self.assertRaises(Denied):
            gate.ai_context(login(),"A","1")  # shared API quota exhausted
        r,now,gate,login,revoke,path=self.licensed_fixture("full")
        with self.assertRaises(Denied):
            gate.ai_context(login(),"A","1")  # no AI module

    def test_f06_ai_context_live_acl_and_licence_revocation(self):
        r,now,gate,login,revoke,path=self.licensed_fixture("ai")
        self.admin.query("DELETE FROM auth.ai_record_permission WHERE principal='alice' AND tenant='A' AND bu='1' AND item_id=1")
        try:
            self.assertEqual(gate.ai_context(login(),"A","1"),{"record_count":0})
        finally:
            self.admin.query("INSERT INTO auth.ai_record_permission VALUES('alice','A','1',1)")
        revoke()
        with self.assertRaises(Denied):
            gate.ai_context(login(),"A","1")
        ordinary=self.open("proof_alice_a1")
        ordinary.query("INSERT INTO auth.ai_record_permission VALUES('alice','A','1',2)","42501")

    def test_f06_ai_context_never_uses_unlicensed_regression_path(self):
        r,now,idp,verifier,gate,claims=self.oidc_fixture()
        state,nonce=gate.begin()
        session=gate.complete(state,idp.token(claims(nonce)))
        with self.assertRaises(Denied):
            gate.ai_context(session,"A","1")
        with self.assertRaises(Denied):
            post_disabled("https://api.example.com",b"{}")

    def transport_fixture(self):
        import ssl
        directory=tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path=Path(directory.name)
        cert=path/"cert.pem"
        key=path/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes",
                        "-keyout",str(key),"-out",str(cert),"-days","1",
                        "-subj","/CN=api.example.com","-addext","subjectAltName=DNS:api.example.com"],
                       check=True,capture_output=True,timeout=15)
        server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(cert,key)
        client=ssl.create_default_context(cafile=str(cert))
        client.minimum_version=ssl.TLSVersion.TLSv1_2
        return server,client

    def local_tls(self,server,client,response,host="api.example.com"):
        import socket
        a,b=socket.socketpair()
        def serve():
            try:
                b.settimeout(3)
                with server.wrap_socket(b,server_side=True) as tls:
                    raw=b""
                    while b"\r\n\r\n" not in raw and len(raw)<4096:
                        chunk=tls.recv(1024)
                        if not chunk:
                            return b""
                        raw+=chunk
                    head,body=raw.split(b"\r\n\r\n",1)
                    while len(body)<2:
                        chunk=tls.recv(1024)
                        if not chunk:
                            return b""
                        body+=chunk
                    tls.sendall(response)
                    return head+b"\r\n\r\n"+body
            except OSError:
                return b""
            finally:
                b.close()
        with ThreadPoolExecutor(max_workers=1) as pool:
            job=pool.submit(serve)
            try:
                result=tls_exchange(a,host,"/v1/messages",b"{}",client)
            finally:
                a.close()
                request=job.result(timeout=10)
        return result,request

    def test_f06_tls_real_handshake_and_hostname_trust(self):
        import ssl
        server,client=self.transport_fixture()
        response=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
        result,request=self.local_tls(server,client,response)
        self.assertEqual(result,b"{}")
        self.assertIn(b"Host: api.example.com\r\n",request)
        self.assertTrue(request.endswith(b"\r\n\r\n{}"))
        with self.assertRaises(Denied):
            self.local_tls(server,client,response,host="other.example.com")
        untrusted=ssl.create_default_context()
        untrusted.minimum_version=ssl.TLSVersion.TLSv1_2
        with self.assertRaises(Denied):
            self.local_tls(server,untrusted,response)

    def test_f06_tls_rejects_redirects_and_ambiguous_or_oversized_responses(self):
        server,client=self.transport_fixture()
        for response in (
            b"HTTP/1.1 302 Found\r\nLocation: https://other.example.com/\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}"):
            with self.assertRaises(Denied):
                self.local_tls(server,client,response)

    def test_f06_numeric_connection_plan_denies_rebinding_candidates(self):
        import socket
        url="https://api.example.com/v1/messages"
        plan=connection_plan(url,url,["8.8.8.8"],["8.8.8.8"],True)
        self.assertEqual(plan,("api.example.com","/v1/messages",socket.AF_INET,("8.8.8.8",443)))
        for candidates in (["8.8.8.8","127.0.0.1"],["1.1.1.1"],["::ffff:8.8.8.8"]):
            with self.assertRaises(Denied):
                connection_plan(url,url,candidates,["8.8.8.8"],True)
        with self.assertRaises(Denied):
            connection_plan(url,url,["8.8.8.8"],["8.8.8.8"])

    def dr_fixture(self,authority_class=R2Proof,seed_usage=False):
        import hashlib
        r=self.r2_fixture(authority_class)
        # Isolated logical recovery set with real journals and a real signed
        # synthetic licence state. No production identity tokens or keys.
        path=r.local.parent
        jobs=JobJournal(path/"dr-jobs.sqlite",r.deployment)
        jobs.initialize()
        replay=ReplayJournal(path/"dr-replay.sqlite",r.deployment)
        replay.initialize()
        replay.consume("webhook","hook1","a"*32,"b"*64)
        jobs.put("c"*64,b"synthetic-approval",b"{}",1800000000)
        jobs.transition("c"*64,"pending","cancelled",1800000000)
        jobs.put("d"*64,b"synthetic-approval",b"{}",1800000000)
        jobs.claim("d"*64,b"synthetic-approval",b"{}",1800000000)
        lic=path/"dr-licence"
        lic.mkdir()
        subprocess.run(["node",str(ROOT.parent/"universal_licence"/"read_fixture.mjs"),
                        "init",str(lic),"1800000000000","full"],check=True,capture_output=True,timeout=15)
        if seed_usage:
            ReadEntitlement(lic).reserve("alice","A","1","list_items",1800000000)
        r.mutate("event1")
        epoch=r.quarantine()
        r.reconcile_epoch()
        head=r.external()
        self.assertEqual(head.phase,"quarantine")
        self.assertEqual(head.epoch,epoch)
        revision,digest=r.witness.read()
        metadata={"deployment":r.deployment,"epoch":epoch,"receipt_revision":revision,
                  "receipt_digest":digest,"audit_sequence":head.audit_sequence,"audit_digest":head.digest}
        dump=subprocess.run(["docker","exec","-e","PGPASSWORD="+PASSWORDS["postgres"],NAME,
            "pg_dump","-h","127.0.0.1","-U","postgres","-d","postgres","--data-only",
            "--table=r2.epoch","--table=r2.effect","--table=r2.outbox","--format=custom"],
            check=True,capture_output=True).stdout
        files={"recovery.sqlite":r.local,"jobs.sqlite":jobs.path,"replay.sqlite":replay.path,
               "licence-state.sqlite":lic/"state.sqlite","licence-config.json":lic/"config.json",
               "licence.json":lic/"licence.json","snapshot.json":lic/"snapshot.json"}
        components={"database.dump":dump,**{k:v.read_bytes() for k,v in files.items()}}
        encryption,authentication=secrets.token_bytes(32),secrets.token_bytes(32)
        bundle=seal(components,metadata,encryption,authentication)
        # Separate authority cluster retains exact expected bundle digest.
        # Admin-only disposable setup, NOT an independently administered vault.
        r.authority.query("CREATE TABLE anchor.backup_checkpoint(singleton boolean PRIMARY KEY CHECK(singleton),digest text NOT NULL)")
        r.authority.query(f"INSERT INTO anchor.backup_checkpoint VALUES(true,'{hashlib.sha256(bundle).hexdigest()}')")
        def verify(raw=bundle,meta=metadata,enc=encryption,mac=authentication):
            current=r.external()
            rev,dig=r.witness.read()
            self.assertEqual(current.phase,"quarantine")
            self.assertEqual((current.epoch,current.audit_sequence,current.digest,rev,dig),
                             (meta["epoch"],meta["audit_sequence"],meta["audit_digest"],
                              meta["receipt_revision"],meta["receipt_digest"]))
            expected=r.authority.query("SELECT digest FROM anchor.backup_checkpoint WHERE singleton")
            self.assertEqual(len(expected),1)
            return open_bundle(raw,expected[0],meta,enc,mac)
        return r,jobs,replay,metadata,files,components,bundle,verify,encryption,authentication

    def test_f07_encrypted_recovery_bundle_and_coordinated_restore(self):
        started=time.monotonic()
        r,jobs,replay,meta,files,components,bundle,verify,enc,mac=self.dr_fixture()
        restored=verify()
        self.assertEqual(restored,components)
        # Deliberate loss in the disposable primary cluster and local journals.
        self.admin.query("TRUNCATE r2.effect,r2.outbox,r2.epoch")
        for path in files.values():
            path.unlink()
        self.assertEqual(r.external().phase,"quarantine")
        with self.assertRaises(AuthorityDenied):
            r.guard()
        subprocess.run(["docker","exec","-i","-e","PGPASSWORD="+PASSWORDS["postgres"],NAME,
            "pg_restore","-h","127.0.0.1","-U","postgres","-d","postgres",
            "--data-only","--single-transaction","--exit-on-error"],input=restored["database.dump"],
            check=True,capture_output=True)
        for key,path in files.items():
            path.write_bytes(restored[key])
        # Only explicit verified recovery may activate the authority again.
        r.reconcile_epoch()
        with self.assertRaises(AuthorityDenied):
            r.guard()
        self.assertEqual(r.local_head(),(meta["audit_sequence"],meta["audit_digest"]))
        with self.assertRaises(Denied):
            replay.consume("webhook","hook1","a"*32,"b"*64)
        for job in ("c"*64,"d"*64):
            with self.assertRaises(Denied):
                jobs.pending(job,1800000000)
        self.assertEqual(read_state(r.local),RecoveryState(2,meta["epoch"]))
        r.activate(meta["epoch"])
        self.assertEqual(r.guard().audit_sequence,1)
        print(f"DR disposable capture/restore/reconcile elapsed_seconds={time.monotonic()-started:.3f}",flush=True)

    def test_f07_bundle_rejects_tamper_wrong_key_and_incomplete_inventory(self):
        r,jobs,replay,meta,files,components,bundle,verify,enc,mac=self.dr_fixture()
        altered=bytearray(bundle)
        altered[len(altered)//2]^=1
        for raw in (bytes(altered),bundle[:-1]):
            with self.assertRaises(Denied):
                verify(raw)
        with self.assertRaises(Denied):
            verify(enc=secrets.token_bytes(32))
        with self.assertRaises(Denied):
            verify(mac=secrets.token_bytes(32))
        for missing in COMPONENTS:
            with self.assertRaises(Denied):
                seal({k:v for k,v in components.items() if k!=missing},meta,enc,mac)

    def test_f07_old_bundle_denied_against_separately_retained_checkpoint(self):
        import hashlib
        r,jobs,replay,meta,files,components,bundle,verify,enc,mac=self.dr_fixture()
        replacement=seal(components,meta,enc,mac)
        self.assertNotEqual(bundle,replacement)
        # Retained digest is updated explicitly by trusted authority operator.
        r.authority.query(f"UPDATE anchor.backup_checkpoint SET digest='{hashlib.sha256(replacement).hexdigest()}'")
        with self.assertRaises(Denied):
            verify(bundle)
        self.assertEqual(verify(replacement),components)
        self.assertEqual(r.external().phase,"quarantine")

    def test_f07_bundle_requires_exact_scope_and_current_receipt(self):
        import hashlib
        r,jobs,replay,meta,files,components,bundle,verify,enc,mac=self.dr_fixture()
        expected=hashlib.sha256(bundle).hexdigest()
        for changes in ({"deployment":str(uuid.uuid4())},{"epoch":str(uuid.uuid4())},
                        {"receipt_revision":meta["receipt_revision"]+1},{"audit_digest":"f"*64}):
            with self.assertRaises(Denied):
                open_bundle(bundle,expected,{**meta,**changes},enc,mac)

    def cutover_fixture(self):
        r,jobs,replay,meta,files,components,bundle,verify,enc,mac=self.dr_fixture(
            CutoverAuthority,seed_usage=True)
        now=[1800000000000]
        r.configure(files,lambda:now[0])
        r.retain_cutover()
        return r,jobs,replay,meta,files,components,bundle,verify,now

    def test_f07_signed_cutover_restores_licence_usage_and_journals(self):
        r,jobs,replay,meta,files,components,bundle,verify,now=self.cutover_fixture()
        restored=verify()
        self.admin.query("TRUNCATE r2.effect,r2.outbox,r2.epoch")
        for path in files.values():
            path.unlink()
        with self.assertRaises(AuthorityDenied):
            r.activate(meta["epoch"])
        subprocess.run(["docker","exec","-i","-e","PGPASSWORD="+PASSWORDS["postgres"],NAME,
            "pg_restore","-h","127.0.0.1","-U","postgres","-d","postgres",
            "--data-only","--single-transaction","--exit-on-error"],input=restored["database.dump"],
            check=True,capture_output=True)
        for key,path in files.items():
            path.write_bytes(restored[key])
        r.reconcile_epoch()
        self.assertEqual(r._runtime()["usage"]["apiCalls"],1)
        r.activate(meta["epoch"])
        self.assertEqual(r.guard().audit_sequence,1)
        bridge=ReadEntitlement(files["licence-state.sqlite"].parent)
        bridge.reserve("alice","A","1","list_items",1800000000)
        with self.assertRaises(Denied):
            bridge.reserve("alice","A","1","list_items",1800000000)
        with self.assertRaises(Denied):
            replay.consume("webhook","hook1","a"*32,"b"*64)

    def test_f07_cutover_partial_restore_and_job_replay_rollback_denied(self):
        r,jobs,replay,meta,files,components,bundle,verify,now=self.cutover_fixture()
        for name,sql in (("jobs.sqlite","UPDATE jobs SET state='pending'"),
                         ("replay.sqlite","DELETE FROM replay"),
                         ("licence-state.sqlite","DELETE FROM effects")):
            with sqlite3.connect(files[name]) as db:
                db.execute(sql)
            with self.assertRaises(AuthorityDenied):
                r.activate(meta["epoch"])
            self.assertEqual(r.external().phase,"quarantine")
            files[name].write_bytes(components[name])
        files["licence-config.json"].unlink()
        with self.assertRaises(AuthorityDenied):
            r.activate(meta["epoch"])
        files["licence-config.json"].write_bytes(components["licence-config.json"])
        r.activate(meta["epoch"])
        self.assertEqual(r.guard().audit_sequence,1)

    def test_f07_cutover_manifest_missing_or_tampered_denied(self):
        r,jobs,replay,meta,files,components,bundle,verify,now=self.cutover_fixture()
        original=r.cutover_floor.read_bytes()
        r.cutover_floor.unlink()
        with self.assertRaises(AuthorityDenied):
            r.activate(meta["epoch"])
        r.cutover_floor.write_bytes(original)
        row=r.authority.query("SELECT signature FROM anchor.cutover_manifest")[0]
        r.authority.query("UPDATE anchor.cutover_manifest SET signature=repeat('0',128)")
        with self.assertRaises(AuthorityDenied):
            r.activate(meta["epoch"])
        r.authority.query(f"UPDATE anchor.cutover_manifest SET signature='{row}'")
        r.activate(meta["epoch"])
        self.assertEqual(r.guard().audit_sequence,1)

    def test_f07_cutover_expired_licence_or_clock_rollback_denied(self):
        r,jobs,replay,meta,files,components,bundle,verify,now=self.cutover_fixture()
        now[0]-=1
        with self.assertRaises(AuthorityDenied):
            r.activate(meta["epoch"])
        now[0]=1800000120001
        with self.assertRaises(AuthorityDenied):
            r.activate(meta["epoch"])
        self.assertEqual(r.external().phase,"quarantine")

    def test_f07_cutover_interrupted_activation_commit_blocks_restart(self):
        r,jobs,replay,meta,files,components,bundle,verify,now=self.cutover_fixture()
        original=r.authority
        class Interrupted:
            def query(self,sql):
                if sql=="COMMIT":
                    original.query("ROLLBACK")
                    raise RuntimeError("simulated activation commit loss")
                return original.query(sql)
        r.authority=Interrupted()
        try:
            with self.assertRaises(AuthorityDenied):
                r.activate(meta["epoch"])
        finally:
            r.authority=original
        self.assertEqual(r.witness.read()[0],meta["receipt_revision"]+1)
        with self.assertRaises(AuthorityDenied):
            r.guard()
        with self.assertRaises(AuthorityDenied):
            r.activate(meta["epoch"])

    def test_f07_compose_isolated_database_and_dependency_readiness(self):
        probe=ComposeProbe()
        self.addCleanup(probe.close)
        probe.start()
        self.assertNotEqual(probe.inspect("primary"),probe.inspect("authority"))
        self.assertTrue(probe.ready())
        probe.query("primary","CREATE TABLE public.proof_marker(value text)")
        probe.query("primary","INSERT INTO public.proof_marker VALUES('primary_only')")
        self.assertEqual(probe.query("authority","SELECT to_regclass('public.proof_marker') IS NULL"),"t")
        probe.compose("stop","authority")
        self.assertFalse(probe.ready())
        self.assertEqual(probe.query("primary","SELECT value FROM public.proof_marker"),"primary_only")
        probe.compose("up","-d","--wait","--wait-timeout","60",timeout=90)
        self.assertTrue(probe.ready())
        self.assertEqual(probe.query("primary","SELECT value FROM public.proof_marker"),"primary_only")

    def custody_fixture(self):
        import hashlib
        r,jobs,replay,meta,files,components,bundle,verify,enc,mac=self.dr_fixture()
        path=r.local.parent
        pairs=[]
        for purpose in ("encryption","authentication"):
            directory=path/purpose
            directory.mkdir(mode=0o700)
            private=directory/"private.pem"
            public=directory/"public.pem"
            subprocess.run(["openssl","genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:3072",
                            "-out",str(private)],check=True,capture_output=True,timeout=20)
            private.chmod(0o600)
            subprocess.run(["openssl","pkey","-in",str(private),"-pubout","-out",str(public)],
                           check=True,capture_output=True,timeout=10)
            pairs.append((private,public))
        context={"deployment":meta["deployment"],"epoch":meta["epoch"],
                 "bundle_digest":hashlib.sha256(bundle).hexdigest()}
        wrapped=wrap_pair(enc,mac,pairs[0][1],pairs[1][1],context)
        r.authority.query("CREATE TABLE anchor.key_capsule(singleton boolean PRIMARY KEY CHECK(singleton),digest text NOT NULL)")
        r.authority.query(f"INSERT INTO anchor.key_capsule VALUES(true,'{hashlib.sha256(wrapped).hexdigest()}')")
        expected=r.authority.query("SELECT digest FROM anchor.key_capsule WHERE singleton")[0]
        return r,meta,components,bundle,context,wrapped,expected,pairs

    def test_f07_backup_key_recovery_with_two_distinct_custodians(self):
        r,meta,components,bundle,context,wrapped,expected,pairs=self.custody_fixture()
        enc,mac=recover_pair(wrapped,expected,context,pairs[0][0],pairs[1][0])
        self.assertEqual(open_bundle(bundle,context["bundle_digest"],meta,enc,mac),components)
        self.assertEqual(r.external().phase,"quarantine")

    def test_f07_key_recovery_missing_swapped_or_foreign_custodian_denied(self):
        r,meta,components,bundle,context,wrapped,expected,pairs=self.custody_fixture()
        for a,b in ((pairs[1][0],pairs[0][0]),(pairs[0][0],pairs[0][0]),
                    (pairs[0][0],pairs[1][0].parent/"missing.pem")):
            with self.assertRaises(Denied):
                recover_pair(wrapped,expected,context,a,b)
        self.assertEqual(r.external().phase,"quarantine")

    def test_f07_key_recovery_rejects_capsule_tamper_and_wrong_backup(self):
        import hashlib
        r,meta,components,bundle,context,wrapped,expected,pairs=self.custody_fixture()
        obj=json.loads(wrapped)
        obj["encryption"]["capsule"]=obj["authentication"]["capsule"]
        modified=canonical(obj)
        with self.assertRaises(Denied):
            recover_pair(modified,expected,context,pairs[0][0],pairs[1][0])
        # Even a substituted retained digest cannot make an OAEP capsule for
        # the wrong custodian/purpose decrypt correctly.
        with self.assertRaises(Denied):
            recover_pair(modified,hashlib.sha256(modified).hexdigest(),context,pairs[0][0],pairs[1][0])
        foreign={**context,"bundle_digest":"0"*64}
        with self.assertRaises(Denied):
            recover_pair(wrapped,expected,foreign,pairs[0][0],pairs[1][0])

    def recovery_fixture(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        journal = Path(directory.name) / "recovery.sqlite"
        epoch = self.admin.query("SELECT value FROM auth.epoch")[0]
        state = initialize(journal, epoch)
        tokens = {actor: secrets.token_hex(32) for actor in ("alice", "bob")}
        return journal, state, tokens

    def test_p06_journal_survives_broker_reconstruction(self):
        journal, state, tokens = self.recovery_fixture()
        for _ in range(2):
            broker = Broker(tokens, Session, lambda: read_state(journal))
            self.assertEqual(read_state(journal), state)
            self.assertEqual(broker.execute(tokens["alice"], "A", "1", "list_items"), ["A1"])

    def test_p06_journal_missing_or_corrupt_denied(self):
        journal, state, tokens = self.recovery_fixture()
        broker = Broker(tokens, Session, lambda: read_state(journal))
        journal.unlink()
        with self.assertRaises(Denied):
            broker.execute(tokens["alice"], "A", "1", "list_items")
        with self.assertRaises(Denied):
            Broker(tokens, Session, lambda: read_state(journal))
        journal.write_bytes(b"invalid sqlite")
        with self.assertRaises(Denied):
            Broker(tokens, Session, lambda: read_state(journal))
        self.assertEqual(state.sequence, 1)

    def test_p06_journal_compare_append_and_epoch_reuse(self):
        journal, initial, _ = self.recovery_fixture()
        with self.assertRaises(FileExistsError):
            initialize(journal, str(uuid.uuid4()))
        second = advance(journal, initial, str(uuid.uuid4()))
        self.assertEqual(second.sequence, 2)
        with self.assertRaises(ValueError):
            advance(journal, initial, str(uuid.uuid4()))
        with self.assertRaises(sqlite3.IntegrityError):
            advance(journal, second, initial.epoch)
        self.assertEqual(read_state(journal), second)

    def test_p06_journal_concurrent_advance_single_winner(self):
        journal, initial, _ = self.recovery_fixture()
        def attempt():
            try:
                return advance(journal, initial, str(uuid.uuid4()))
            except ValueError:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(attempt) for _ in range(2)]
            results = [f.result(timeout=5) for f in futures]
        winners = [r for r in results if r is not None]
        self.assertEqual(len(winners), 1)
        self.assertEqual(read_state(journal), winners[0])

    def test_p06_journal_advance_quarantines_old_broker_and_database(self):
        journal, initial, tokens = self.recovery_fixture()
        old = Broker(tokens, Session, lambda: read_state(journal))
        new = advance(journal, initial, str(uuid.uuid4()))
        with self.assertRaises(Denied):
            old.execute(tokens["alice"], "A", "1", "list_items")
        replacement = Broker(tokens, Session, lambda: read_state(journal))
        with self.assertRaises(Denied):
            replacement.execute(tokens["alice"], "A", "1", "list_items")
        self.admin.query(f"UPDATE auth.epoch SET value='{new.epoch}'::uuid")
        self.assertEqual(replacement.execute(tokens["alice"], "A", "1", "list_items"), ["A1"])
        with self.assertRaises(Denied):
            old.execute(tokens["alice"], "A", "1", "list_items")

    def test_p06_journal_change_during_read_suppresses_result(self):
        journal, initial, tokens = self.recovery_fixture()
        class RotateDuringRead(Session):
            def query(self, sql, state="00000"):
                rows = super().query(sql, state)
                if sql.startswith("SELECT value FROM crm.item"):
                    advance(journal, initial, str(uuid.uuid4()))
                return rows
        def factory(role):
            return RotateDuringRead(role) if role == "proof_a1" else Session(role)
        broker = Broker(tokens, factory, lambda: read_state(journal))
        with self.assertRaises(Denied):
            broker.execute(tokens["alice"], "A", "1", "list_items")
        self.assertEqual(read_state(journal).sequence, 2)

    def test_p05_cancel_active_statement_and_discard_session(self):
        scoped = self.open("proof_a1")
        pid, xid = self.begin(scoped)
        self.issue((pid, xid))
        self.assertEqual(self.values(scoped), ["A1"])
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(scoped.query, "SELECT pg_sleep(20)", "57014")
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if self.admin.query(
                    f"SELECT count(*) FROM pg_stat_activity WHERE pid={pid} AND wait_event='PgSleep'"
                ) == ["1"]:
                    break
                time.sleep(0.05)
            else:
                self.fail("query never entered sleep")
            self.assertEqual(self.admin.query(f"SELECT pg_cancel_backend({pid})"), ["t"])
            future.result(timeout=5)
        scoped.query("ROLLBACK")
        scoped.close()
        self.sessions.remove(scoped)
        replacement = self.open("proof_a1")
        self.begin(replacement)
        self.assertEqual(self.values(replacement), [])
        replacement.query("ROLLBACK")
        self.issue(self.begin(replacement))
        self.assertEqual(self.values(replacement), ["A1"])
        replacement.query("ROLLBACK")

    def test_p05_broker_connection_loss_denies_and_closes(self):
        opened = []
        admin = self.admin
        class LostRuntime(Session):
            def query(self, sql, state="00000"):
                if sql.startswith("SELECT value FROM crm.item"):
                    pid = super().query("SELECT pg_backend_pid()")[0]
                    admin.query(f"SELECT pg_terminate_backend({pid})")
                return super().query(sql, state)
        def factory(role):
            s = LostRuntime(role) if role == "proof_a1" else Session(role)
            opened.append(s)
            return s
        broker, tokens = self.broker(factory)
        with self.assertRaisesRegex(Denied, "^denied$"):
            broker.execute(tokens["alice"], "A", "1", "list_items")
        self.assertEqual(len(opened), 2)
        self.assertTrue(all(s.p.poll() is not None for s in opened))
        healthy, tokens = self.broker()
        self.assertEqual(healthy.execute(tokens["alice"], "A", "1", "list_items"), ["A1"])

    def test_p05_broker_cleanup_failure_no_result(self):
        opened = []
        class BadCleanup(Session):
            def close(self):
                super().close()
                raise RuntimeError("synthetic cleanup failure")
        def factory(role):
            s = BadCleanup(role) if role == "proof_issuer_a" else Session(role)
            opened.append(s)
            return s
        broker, tokens = self.broker(factory)
        with self.assertRaisesRegex(Denied, "^denied$"):
            broker.execute(tokens["alice"], "A", "1", "list_items")
        self.assertEqual(len(opened), 2)
        self.assertTrue(all(s.p.poll() is not None for s in opened))

    def test_p06_external_epoch_mismatch_denies_broker(self):
        broker, tokens = self.broker()
        self.assertEqual(broker.execute(tokens["alice"], "A", "1", "list_items"), ["A1"])
        self.admin.query("UPDATE auth.epoch SET value=gen_random_uuid()")
        with self.assertRaisesRegex(Denied, "^denied$"):
            broker.execute(tokens["alice"], "A", "1", "list_items")
        # Explicit test operator adoption; not automatic on untrusted restore.
        replacement, new_tokens = self.broker()
        self.assertEqual(replacement.execute(new_tokens["alice"], "A", "1", "list_items"), ["A1"])

    def test_p06_logical_restore_rejects_rolled_back_epoch(self):
        # Real pg_dump/pg_restore of authority data into the disposable DB.
        # No production database or credentials are involved.
        old_epoch = self.admin.query("SELECT value FROM auth.epoch")[0]
        self.issue(self.begin())
        self.assertEqual(self.values(), ["A1"])
        self.a.query("COMMIT")
        dump = subprocess.run(
            ["docker", "exec", "-e", "PGPASSWORD="+PASSWORDS["postgres"], NAME,
             "pg_dump", "-h", "127.0.0.1", "-U", "postgres", "-d", "postgres",
             "--data-only", "--table=auth.epoch", "--table=auth.binding",
             "--table=auth.membership", "--table=auth.ai_record_permission", "--format=custom"],
            check=True, capture_output=True).stdout
        self.admin.query("UPDATE auth.membership SET active=false,revision=revision+1 WHERE principal='alice' AND tenant='A' AND bu='1'")
        self.admin.query("UPDATE auth.epoch SET value=gen_random_uuid()")
        expected_epoch = self.admin.query("SELECT value FROM auth.epoch")[0]
        broker, tokens = self.broker()
        self.assertNotEqual(old_epoch, expected_epoch)
        try:
            self.admin.query("TRUNCATE auth.binding,auth.ai_record_permission,auth.membership,auth.epoch")
            subprocess.run(
                ["docker", "exec", "-i", "-e", "PGPASSWORD="+PASSWORDS["postgres"], NAME,
                 "pg_restore", "-h", "127.0.0.1", "-U", "postgres", "-d", "postgres",
                 "--data-only", "--single-transaction", "--exit-on-error"], input=dump, check=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            self.assertEqual(self.admin.query("SELECT value FROM auth.epoch"), [old_epoch])
            self.assertEqual(self.admin.query("SELECT principal,tenant,bu,item_id FROM auth.ai_record_permission ORDER BY principal,tenant,bu,item_id"),["alice|A|1|1"])
            self.assertEqual(self.admin.query(
                "SELECT active FROM auth.membership WHERE principal='alice' AND tenant='A' AND bu='1'"), ["t"])
            with self.assertRaisesRegex(Denied, "^denied$"):
                broker.execute(tokens["alice"], "A", "1", "list_items")
            self.begin()
            self.assertEqual(self.values(), [])
            self.a.query("ROLLBACK")
        finally:
            # Restore stays quarantined until authority is reconciled and epoch
            # rotated. Synthetic operator explicitly restores known-good state.
            self.admin.query("UPDATE auth.membership SET active=true,revision=revision+1 WHERE principal='alice' AND tenant='A' AND bu='1'")
            self.admin.query("UPDATE auth.epoch SET value=gen_random_uuid()")
        replacement, new_tokens = self.broker()
        self.assertEqual(replacement.execute(new_tokens["alice"], "A", "1", "list_items"), ["A1"])

    def test_p04_scope_login_cannot_signal_foreign_backend(self):
        a = self.open("proof_a1")
        b = self.open("proof_b1")
        pid, _ = self.begin(b)
        a.query(f"SELECT pg_cancel_backend({pid})", "42501")
        a.query(f"SELECT pg_terminate_backend({pid})", "42501")
        self.issue((pid, b.query("SELECT pg_current_xact_id()")[0]), tenant="B", issuer=self.ib)
        self.assertEqual(self.values(b), ["B1"])
        b.query("ROLLBACK")

    def test_p04_runtime_cannot_read_recovery_epoch_function(self):
        for role in ("proof_runtime", "proof_a1", "proof_b1"):
            scoped = self.open(role)
            scoped.query("SELECT auth.current_epoch()", "42501")

    def test_p08_broker_authenticates_and_binds_fresh_sessions(self):
        broker, tokens = self.broker()
        self.assertEqual(broker.execute(tokens["alice"], "A", "1", "list_items"), ["A1"])
        self.assertEqual(broker.execute(tokens["alice"], "A", "2", "list_notes"), ["note-A2"])
        self.assertEqual(broker.execute(tokens["bob"], "B", "1", "list_items"), ["B1"])
        self.assertEqual(broker.execute(tokens["bob"], "B", "2", "list_items"), ["B2"])

    def test_p08_broker_denies_bad_credentials_scope_and_operation(self):
        broker, tokens = self.broker()
        for token, tenant, bu, op in (
            ("invalid", "A", "1", "list_items"),
            (secrets.token_hex(32), "A", "1", "list_items"),
            (tokens["alice"], "B", "1", "list_items"),
            (tokens["bob"], "A", "2", "list_items"),
            (tokens["alice"], "A", "*", "list_items"),
            (tokens["alice"], "A", "1", "SELECT * FROM auth.binding"),
            (tokens["alice"], "A", "1", ["list_items"]),
        ):
            with self.assertRaisesRegex(Denied, "^denied$"):
                broker.execute(token, tenant, bu, op)
        self.assertEqual(broker.execute(tokens["alice"], "A", "1", "list_items"), ["A1"])

    def test_p08_broker_rejects_caller_target_injection(self):
        broker, tokens = self.broker()
        for extra in ({"actor": "bob"}, {"target_pid": 1}, {"target_xid": "42"},
                      {"role": "postgres"}, {"sql": "SELECT 1"}, {"connection": self.a}):
            with self.assertRaises(TypeError):
                broker.execute(tokens["alice"], "A", "1", "list_items", **extra)

    def test_p08_broker_revoked_membership_denied(self):
        broker, tokens = self.broker()
        try:
            self.admin.query("UPDATE auth.membership SET active=false,revision=revision+1 WHERE principal='alice' AND tenant='A' AND bu='1'")
            with self.assertRaises(Denied):
                broker.execute(tokens["alice"], "A", "1", "list_items")
            self.assertEqual(broker.execute(tokens["alice"], "A", "2", "list_items"), ["A2"])
        finally:
            self.admin.query("UPDATE auth.membership SET active=true,revision=revision+1 WHERE principal='alice' AND tenant='A' AND bu='1'")

    def test_p08_broker_disposes_connections_on_success_and_failure(self):
        opened = []
        def factory(role):
            session = Session(role)
            opened.append(session)
            return session
        broker, tokens = self.broker(factory)
        self.assertEqual(broker.execute(tokens["alice"], "A", "1", "list_items"), ["A1"])
        with self.assertRaises(Denied):
            broker.execute(tokens["alice"], "B", "1", "list_items")
        self.assertEqual(len(opened), 4)
        self.assertTrue(all(s.p.poll() is not None for s in opened))

    def test_p04_scope_login_rejects_foreign_issuance_and_role_switch(self):
        scoped = self.open("proof_a1")
        binding = self.begin(scoped)
        self.issue(binding, tenant="B", issuer=self.ib, state="42501")
        self.issue(binding, bu="2", state="42501")
        self.assertEqual(self.values(scoped), [])
        self.issue(binding)
        self.assertEqual(self.values(scoped), ["A1"])
        scoped.query("SAVEPOINT denied")
        scoped.query("SET ROLE proof_b1", "42501")
        scoped.query("ROLLBACK TO denied")
        scoped.query("SET SESSION AUTHORIZATION proof_b1", "42501")
        scoped.query("ROLLBACK TO denied")
        scoped.query("INSERT INTO crm.item VALUES ('B','1',9,'bad')", "42501")
        scoped.query("ROLLBACK TO denied")
        self.assertEqual(self.values(scoped), ["A1"])
        scoped.query("ROLLBACK")

    def test_p04_scope_login_cannot_mint_context_or_read_authority(self):
        scoped = self.open("proof_b2")
        binding = self.begin(scoped)
        self.issue(binding, tenant="B", bu="2", issuer=self.ib)
        self.assertEqual(self.values(scoped), ["B2"])
        scoped.query("SAVEPOINT denied")
        self.issue(binding, tenant="B", bu="2", issuer=scoped, state="42501")
        scoped.query("ROLLBACK TO denied")
        scoped.query("SELECT * FROM auth.scope_login", "42501")
        scoped.query("ROLLBACK TO denied")
        scoped.query("SELECT query FROM pg_catalog.pg_stat_activity", "42501")
        scoped.query("ROLLBACK")
        self.assertEqual(self.values(scoped), [])

    def test_p02_live_target_validation(self):
        pid, xid = self.begin()
        self.issue(("2147483647", xid), state="42501")
        self.issue((pid, str(int(xid) + 1)), state="42501")
        self.assertEqual(self.values(), [])
        self.issue((pid, xid))
        self.assertEqual(self.values(), ["A1"])
        self.a.query("ROLLBACK")
        self.issue((pid, xid), state="42501")

    def test_p03_session_reset_prepared_cursor_and_scope_switch(self):
        self.issue(self.begin())
        self.a.query("PREPARE scoped AS SELECT value FROM crm.item ORDER BY id")
        self.assertEqual(self.a.query("EXECUTE scoped"), ["A1"])
        self.a.query("DECLARE saved CURSOR WITH HOLD FOR SELECT value FROM crm.item")
        self.a.query("COMMIT")
        # A retained cursor is sensitive state, not a new RLS authorisation.
        self.a.reset()
        self.a.query("FETCH ALL FROM saved", "34000")
        self.a.query("EXECUTE scoped", "26000")
        self.issue(self.begin(), tenant="B", issuer=self.ib)
        self.assertEqual(self.values(), ["B1"])
        self.a.query("ROLLBACK")
        self.a.reset()
        self.assertEqual(self.values(), [])

    def test_p03_prepared_plan_rechecks_scope_without_reset(self):
        self.issue(self.begin())
        self.a.query("PREPARE scoped AS SELECT value FROM crm.item ORDER BY id")
        self.assertEqual(self.a.query("EXECUTE scoped"), ["A1"])
        self.a.query("COMMIT")
        self.assertEqual(self.a.query("EXECUTE scoped"), [])
        self.issue(self.begin(), tenant="B", issuer=self.ib)
        self.assertEqual(self.a.query("EXECUTE scoped"), ["B1"])
        self.a.query("ROLLBACK")
        self.a.reset()

    def test_p04_statistics_and_authority_role_access(self):
        self.assertEqual(self.admin.query(
            "SELECT pg_has_role('proof_runtime','pg_read_all_stats','MEMBER')"), ["f"])
        self.assertEqual(self.admin.query(
            "SELECT has_table_privilege('proof_runtime','auth.binding','SELECT')"), ["f"])
        self.assertEqual(self.admin.query(
            "SELECT has_function_privilege('proof_runtime','auth.issue(integer,xid8,text,text)','EXECUTE')"), ["f"])
        self.a.query("SET ROLE pg_read_all_stats", "42501")
        self.a.query("SELECT * FROM pg_catalog.pg_stat_activity", "42501")
        self.a.query("SELECT * FROM auth.issuer", "42501")

    def test_p05_failed_transaction_reset(self):
        self.issue(self.begin())
        self.a.query("SELECT 1/0", "22012")
        self.a.reset()
        self.assertEqual(self.values(), [])
        self.issue(self.begin(), tenant="B", issuer=self.ib)
        self.assertEqual(self.values(), ["B1"])
        self.a.query("ROLLBACK")

    def test_p06_epoch_cannot_rebind_active_transaction(self):
        binding = self.begin()
        self.issue(binding)
        self.assertEqual(self.values(), ["A1"])
        self.admin.query("UPDATE auth.epoch SET value=gen_random_uuid()")
        self.assertEqual(self.values(), [])
        self.issue(binding, tenant="B", issuer=self.ib, state="23505")
        self.assertEqual(self.values(), [])
        self.a.query("ROLLBACK")

    def test_p06_restart_invalidates_old_binding(self):
        binding = self.begin()
        self.issue(binding)
        self.assertEqual(self.values(), ["A1"])
        self.a.query("COMMIT")
        old_boot = self.admin.query("SELECT pg_postmaster_start_time()")[0]
        for session in reversed(self.sessions):
            session.close()
        self.sessions.clear()
        docker("restart", NAME, stdout=subprocess.DEVNULL)
        wait_ready()
        self.admin = self.open("postgres")
        self.a = self.open("proof_runtime")
        self.ia = self.open("proof_issuer_a")
        self.ib = self.open("proof_issuer_b")
        self.assertNotEqual(self.admin.query("SELECT pg_postmaster_start_time()")[0], old_boot)
        self.assertEqual(self.admin.query("SELECT count(*)>0 FROM auth.binding"), ["t"])
        self.begin()
        self.assertEqual(self.values(), [])
        self.a.query("ROLLBACK")
        self.issue(self.begin())
        self.assertEqual(self.values(), ["A1"])
        self.a.query("ROLLBACK")

    def test_p01_absent_context_and_spoofed_settings(self):
        self.begin()
        self.assertEqual(self.values(), [])
        self.a.query("SET LOCAL crm.tenant='A'")
        self.a.query("SET LOCAL crm.bu='1'")
        self.assertEqual(self.values(), [])

    def test_p01_cross_scope_crud_and_join(self):
        self.issue(self.begin())
        self.assertEqual(self.values(), ["A1"])
        self.assertEqual(self.a.query("SELECT n.value FROM crm.note n JOIN crm.item i USING(tenant,bu)"), ["note-A1"])
        self.assertEqual(self.a.query("UPDATE crm.item SET value='forbidden' WHERE tenant='B' RETURNING value"), [])
        self.assertEqual(self.a.query("DELETE FROM crm.item WHERE tenant='A' AND bu='2' RETURNING value"), [])
        self.a.query("SAVEPOINT denied")
        self.a.query("INSERT INTO crm.item VALUES ('B','1',9,'bad')", "42501")
        self.a.query("ROLLBACK TO denied")
        self.a.query("INSERT INTO crm.item VALUES ('A','2',9,'bad')", "42501")
        self.a.query("ROLLBACK TO denied")
        self.a.query("INSERT INTO crm.item VALUES ('A','1',9,'allowed')")
        self.assertEqual(self.a.query("UPDATE crm.item SET value='changed' WHERE id=9 RETURNING value"), ["changed"])
        self.assertEqual(self.a.query("DELETE FROM crm.item WHERE id=9 RETURNING value"), ["changed"])
        self.a.query("ROLLBACK")
        self.assertEqual(self.admin.query("SELECT value FROM crm.item ORDER BY tenant,bu,id"), ["A1","A2","B1","B2"])

    def test_p01_composite_fk_and_upsert(self):
        self.issue(self.begin())
        self.a.query("SAVEPOINT denied")
        self.a.query("INSERT INTO crm.note VALUES ('A','1',8,999,'bad')", "23503")
        self.a.query("ROLLBACK TO denied")
        self.a.query("INSERT INTO crm.item VALUES ('B','1',1,'bad') ON CONFLICT(tenant,bu,id) DO UPDATE SET value=excluded.value", "42501")
        self.a.query("ROLLBACK TO denied")
        self.a.query("UPDATE crm.item SET tenant='B' WHERE id=1", "42501")
        self.a.query("ROLLBACK")

    def test_p02_p04_runtime_cannot_issue_or_mutate_authority(self):
        binding = self.begin()
        self.a.query("SAVEPOINT denied")
        self.issue(binding, issuer=self.a, state="42501")
        self.a.query("ROLLBACK TO denied")
        self.a.query("SELECT * FROM auth.binding", "42501")
        self.a.query("ROLLBACK TO denied")
        self.a.query("UPDATE auth.membership SET active=true", "42501")
        self.a.query("ROLLBACK TO denied")
        self.a.query("SET ROLE proof_auth_owner", "42501")
        self.a.query("ROLLBACK TO denied")
        self.a.query("TRUNCATE crm.item CASCADE", "42501")
        self.a.query("ROLLBACK TO denied")
        self.a.query("CREATE TEMP TABLE binding(x int)", "42501")
        self.a.query("ROLLBACK TO denied")
        self.a.query("ALTER TABLE crm.item DISABLE ROW LEVEL SECURITY", "42501")
        self.a.query("ROLLBACK TO denied")
        self.a.query("SET LOCAL row_security=off")
        self.a.query("SELECT * FROM crm.item", "42501")
        self.a.query("ROLLBACK")

    def test_p03_p08_unique_binding_and_concurrent_sessions(self):
        binding = self.begin()
        self.issue(binding)
        self.issue(binding, bu="2", state="23505")
        self.issue(binding, tenant="B", issuer=self.ib, state="23505")
        b = self.open("proof_runtime")
        self.issue(self.begin(b), tenant="B", issuer=self.ib)
        self.assertEqual(self.values(), ["A1"])
        self.assertEqual(self.values(b), ["B1"])
        self.a.query("SAVEPOINT keep_scope")
        self.a.query("SET LOCAL crm.tenant='B'")
        self.a.query("ROLLBACK TO keep_scope")
        self.assertEqual(self.values(), ["A1"])
        self.a.query("COMMIT")
        self.begin()
        self.assertEqual(self.values(), [])
        self.a.query("ROLLBACK")
        self.assertEqual(self.values(b), ["B1"])
        b.query("ROLLBACK")

    def test_p04_catalog_query_text_denied(self):
        self.a.query("SELECT query FROM pg_catalog.pg_stat_activity", "42501")
        self.a.query("SELECT * FROM pg_catalog.pg_stat_get_activity(NULL)", "42501")
        self.assertEqual(self.admin.query(
            "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
            "WHERE n.nspname='crm' AND c.relkind='r' AND c.relrowsecurity AND c.relforcerowsecurity"), ["2"])
        self.assertEqual(self.admin.query(
            "SELECT count(*) FROM pg_roles WHERE rolname='proof_runtime' AND NOT rolsuper "
            "AND NOT rolbypassrls AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolreplication"), ["1"])
        self.assertEqual(self.admin.query(
            "SELECT count(*) FROM pg_auth_members WHERE member=(SELECT oid FROM pg_roles WHERE rolname='proof_runtime')"), ["0"])

    def test_p05_revocation_and_revision(self):
        self.issue(self.begin())
        self.assertEqual(self.values(), ["A1"])
        try:
            self.admin.query("UPDATE auth.membership SET active=false,revision=revision+1 WHERE principal='alice' AND tenant='A' AND bu='1'")
            self.assertEqual(self.values(), [])
            self.admin.query("UPDATE auth.membership SET active=true,revision=revision+1 WHERE principal='alice' AND tenant='A' AND bu='1'")
            self.assertEqual(self.values(), [])
        finally:
            self.admin.query("UPDATE auth.membership SET active=true WHERE principal='alice' AND tenant='A' AND bu='1'")
        self.a.query("ROLLBACK")

    def test_p05_unsupported_isolation_denied(self):
        for isolation in ("REPEATABLE READ", "SERIALIZABLE"):
            self.issue(self.begin(isolation=isolation))
            self.assertEqual(self.values(), [])
            self.a.query("ROLLBACK")

    def test_p05_expired_binding(self):
        pid, xid = self.begin()
        self.issue((pid,xid))
        self.assertEqual(self.values(), ["A1"])
        self.admin.query(f"UPDATE auth.binding SET expires=clock_timestamp()-interval '1 second' WHERE pid={pid} AND xid='{xid}'::xid8")
        self.assertEqual(self.values(), [])
        self.a.query("ROLLBACK")

    def test_p05_real_expiry_and_cursor_limitation(self):
        self.issue(self.begin())
        self.assertEqual(self.values(), ["A1"])
        self.a.query("DECLARE held CURSOR WITH HOLD FOR SELECT value FROM crm.item ORDER BY id")
        self.a.query("COMMIT")
        # A held cursor may retain previously authorised results. This is not a
        # new authorization. Never claim revocation erases already returned data.
        self.assertEqual(self.a.query("FETCH ALL FROM held"), ["A1"])
        self.a.query("CLOSE held")
        self.assertEqual(self.values(), [])
        self.issue(self.begin())
        self.assertEqual(self.values(), ["A1"])
        actor = self.open("proof_alice_a1")
        late = self.open("proof_charlie_a1")
        epoch = self.actor_epoch()
        self.begin(actor)
        actor.query("SAVEPOINT before_bind")
        actor.query(f"SELECT auth.bind_self('A','1','{epoch}')")
        self.assertEqual(self.values(actor), ["A1"])
        self.begin(late)
        # Share the existing real expiry wait across all three transactions.
        time.sleep(31)
        self.assertEqual(self.values(), [])
        self.assertEqual(self.values(actor), [])
        actor.query("ROLLBACK TO SAVEPOINT before_bind")
        actor.query(f"SELECT auth.bind_self('A','1','{epoch}')", "42501")
        late.query(f"SELECT auth.bind_self('A','1','{epoch}')", "42501")
        actor.query("ROLLBACK")
        late.query("ROLLBACK")
        self.a.query("ROLLBACK")
        self.begin(actor)
        actor.query(f"SELECT auth.bind_self('A','1','{epoch}')")
        self.assertEqual(self.values(actor), ["A1"])
        actor.query("ROLLBACK")

    def test_p06_epoch_rotation_invalidates_binding(self):
        self.issue(self.begin())
        self.assertEqual(self.values(), ["A1"])
        self.admin.query("UPDATE auth.epoch SET value=gen_random_uuid()")
        self.assertEqual(self.values(), [])
        self.a.query("ROLLBACK")

    def test_p08_issuer_denies_foreign_membership_and_runtime_login(self):
        binding = self.begin()
        self.issue(binding, tenant="B", issuer=self.ia, state="42501")
        self.issue(binding, tenant="A", issuer=self.ib, state="42501")
        self.assertEqual(self.values(), [])
        self.issue(binding)
        self.assertEqual(self.values(), ["A1"])
        self.a.query("ROLLBACK")


def wait_ready(container=NAME):
    for _ in range(60):
        ready = subprocess.run(["docker", "exec", container, "pg_isready", "-h", "127.0.0.1"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if ready.returncode == 0:
            return
        time.sleep(1)
    raise RuntimeError("PostgreSQL did not become ready")


def main():
    # The only accepted image is the digest verified in Run #10.
    docker("pull", IMAGE, stdout=subprocess.DEVNULL)
    digest = docker("image", "inspect", "--format", "{{index .RepoDigests 0}}",
                    IMAGE, capture_output=True).stdout.strip()
    if not re.fullmatch(r"[^\s]+@sha256:[0-9a-f]{64}", digest):
        raise RuntimeError("missing immutable image digest")
    if digest.split("@", 1)[1] != PINNED_IMAGE.split("@", 1)[1]:
        raise RuntimeError("PostgreSQL digest mismatch")
    print("PostgreSQL image:", digest, flush=True)
    try:
        docker("run", "-d", "--network", "none", "--name", NAME,
               "-e", "POSTGRES_PASSWORD=" + PASSWORDS["postgres"],
               "-e", "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256",
               digest, stdout=subprocess.DEVNULL)
        wait_ready()
        docker("run", "-d", "--network", "none", "--name", AUTHORITY_NAME,
               "-e", "POSTGRES_PASSWORD=" + AUTHORITY_PASSWORD,
               "-e", "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256",
               digest, stdout=subprocess.DEVNULL)
        wait_ready(AUTHORITY_NAME)
        args = command("postgres") + ["-v","ON_ERROR_STOP=1",
                 "-v","runtime_pw="+PASSWORDS["proof_runtime"],
                 "-v","issuer_a_pw="+PASSWORDS["proof_issuer_a"],
                 "-v","issuer_b_pw="+PASSWORDS["proof_issuer_b"]]
        for role in ("proof_a1", "proof_a2", "proof_b1", "proof_b2",
                     "proof_alice_a1", "proof_charlie_a1", "proof_bob_b1"):
            args.extend(["-v", role+"_pw="+PASSWORDS[role]])
        setup = subprocess.run(args, input=(ROOT / "bootstrap.sql").read_text(),
                               text=True, capture_output=True)
        if setup.returncode:
            # Do not emit raw bootstrap diagnostics containing password literals.
            raise RuntimeError("bootstrap SQL failed; reproduce with disposable local credentials")
        with_version = subprocess.run(command("postgres")+["-c","SHOW server_version"],
                                      text=True, check=True, capture_output=True)
        print("Server:", with_version.stdout.strip(), "merge SHA:", os.environ.get("GITHUB_SHA", "local"),
              "PR head:", os.environ.get("PROOF_PR_HEAD", "local"), flush=True)
        result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Boundary))
        if not result.wasSuccessful() or result.skipped or result.testsRun != 129:
            raise SystemExit(1)
    finally:
        for container in (NAME, AUTHORITY_NAME):
            subprocess.run(["docker","rm","-f","-v",container],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
