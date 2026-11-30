"""Disposable Compose qualification; no customer deployment or external network."""
import json
import os
import secrets
import subprocess
import tempfile
import time
from pathlib import Path
from broker import Denied
from integration_boundary import need

IMAGE="postgres@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328"
PROFILE=Path(__file__).resolve().parent/"deployment.compose.json"
ROLES=("primary","authority")


class ComposeProbe:
    def __init__(self):
        self.directory=tempfile.TemporaryDirectory(prefix="cephas-compose-")
        self.path=Path(self.directory.name)
        self.project="cephasdr"+secrets.token_hex(6)
        self.passwords={r:secrets.token_hex(32) for r in ROLES}
        self.command=["docker","compose","--project-name",self.project,
                      "--project-directory",str(self.path),"-f",str(self.path/"compose.json")]

    def _run(self,args,timeout=60,check=True):
        result=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
        if check:
            need(result.returncode==0)
        return result

    def compose(self,*args,timeout=60,check=True):
        return self._run(self.command+list(args),timeout,check)

    def start(self):
        try:
            profile=json.loads(PROFILE.read_text())
            need(set(profile["services"])==set(ROLES))
            for role in ROLES:
                svc=profile["services"][role]
                need(svc["image"]==IMAGE and svc["network_mode"]=="none"
                     and svc["pull_policy"]=="never" and "ports" not in svc
                     and "privileged" not in svc and "build" not in svc
                     and svc["secrets"]==[role+"_password"]
                     and svc["volumes"]==[role+"_data:/var/lib/postgresql"])
                secret=self.path/(role+".password")
                # Test-only Compose file-backed secret. Private parent, readable
                # by PostgreSQL's container UID after entrypoint drops root.
                secret.write_text(self.passwords[role]+"\n")
                secret.chmod(0o444)
            (self.path/"compose.json").write_text(PROFILE.read_text())
            self.compose("config","--quiet")
            self.compose("up","-d","--wait","--wait-timeout","60",timeout=90)
        except Exception:
            self.close()
            raise Denied("deployment qualification failed") from None

    def inspect(self,role):
        need(role in ROLES)
        cid=self.compose("ps","-q",role).stdout.strip()
        need(len(cid)==64 and all(c in "0123456789abcdef" for c in cid))
        obj=json.loads(self._run(["docker","inspect",cid]).stdout)[0]
        host=obj["HostConfig"]
        need(host["NetworkMode"]=="none" and not host["Privileged"]
             and not host["PortBindings"] and not host["PublishAllPorts"])
        need("no-new-privileges:true" in host["SecurityOpt"])
        need(obj["Config"]["Image"]==IMAGE)
        env=obj["Config"]["Env"]
        need("POSTGRES_PASSWORD_FILE=/run/secrets/"+role+"_password" in env)
        need(not any(x.startswith("POSTGRES_PASSWORD=") for x in env))
        mounts=obj["Mounts"]
        secrets_mount=[m for m in mounts if m["Destination"].startswith("/run/secrets/")]
        need(len(secrets_mount)==1 and secrets_mount[0]["Destination"]=="/run/secrets/"+role+"_password"
             and not secrets_mount[0]["RW"])
        data=[m for m in mounts if m["Destination"]=="/var/lib/postgresql"]
        need(len(data)==1 and data[0]["Type"]=="volume")
        need(obj["State"]["Health"]["Status"]=="healthy")
        # Official image initializes as root, then runs PostgreSQL unprivileged.
        uid=self.compose("exec","-T",role,"sh","-c",
                         "awk '/^Uid:/{print $2}' /proc/1/status").stdout.strip()
        need(uid.isdigit() and int(uid)!=0)
        return data[0]["Name"]

    def query(self,role,sql):
        need(role in ROLES)
        # No secret passed in argv or host environment. Only fixed test SQL.
        return self.compose("exec","-T",role,"sh","-ec",
            'PGPASSWORD="$(cat "$POSTGRES_PASSWORD_FILE")" exec psql -X -qAt -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d postgres -c "$1"',
            "probe",sql,timeout=15).stdout.strip()

    def ready(self):
        try:
            for role in ROLES:
                self.inspect(role)
                need(self.query(role,"SELECT 1")=="1")
            return True
        except Exception:
            return False

    def close(self):
        try:
            if (self.path/"compose.json").exists():
                self.compose("down","--volumes","--remove-orphans",timeout=45)
        finally:
            self.directory.cleanup()
