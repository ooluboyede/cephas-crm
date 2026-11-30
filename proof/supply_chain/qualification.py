"""Reproducible *source* qualification for the disposable foundation proof."""
import ast
import hashlib
import io
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

DOMAIN=b"CEPHAS-CRM-PROOF-PROVENANCE-V1\x00"
ROOT=Path(__file__).resolve().parents[2]
LOCK="proof/supply_chain/inventory.json"
IMAGE="postgres@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328"
ACTION="actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803"
NODE={"node:test","node:assert/strict","node:crypto","node:fs","node:path","node:sqlite","node:worker_threads","node:os"}


def need(ok):
    if not ok:
        raise ValueError("qualification denied")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")


def run(*args,root=ROOT):
    return subprocess.run(args,cwd=root,check=True,capture_output=True,timeout=20).stdout


def inventory(root=ROOT):
    lock=json.loads((root/LOCK).read_bytes())
    need(lock["version"]==1 and lock["scope"]=="disposable-foundation-proof")
    need(lock["postgres_image"]==IMAGE and lock["checkout_action"]==ACTION)
    need(lock["python_external_packages"]==lock["node_external_packages"]==[])
    data={}
    # Bind source to exact Git index and regular tracked files, not a mutable
    # filesystem walk or ignored generated artefacts.
    raw=run("git","ls-files","--stage","-z","--","proof",".github/workflows",root=root)
    for entry in raw.split(b"\0"):
        if not entry:
            continue
        info,name=entry.split(b"\t",1)
        mode,oid,stage=info.decode("ascii").split()
        name=name.decode("ascii")
        need(mode=="100644" and stage=="0" and name not in data)
        need(re.fullmatch(r"[A-Za-z0-9_./-]+",name) and all(x not in ("",".","..") for x in name.split("/")))
        path=root/name
        need(not any((root.joinpath(*name.split("/")[:n])).is_symlink() for n in range(1,len(name.split("/"))+1)))
        need(stat.S_ISREG(path.stat().st_mode) and path.stat().st_size<=2**20)
        content=path.read_bytes()
        need(run("git","cat-file","blob",oid,root=root)==content)
        data[name]=content
    need(sorted(data)==lock["files"] and len(data)>0)
    return data


def check_imports(files):
    # Deliberately narrow source-policy checks; not a language-complete scanner.
    for path,raw in files.items():
        if path.endswith(".py"):
            local={Path(p).stem for p in files if p.endswith(".py") and Path(p).parent==Path(path).parent}
            for node in ast.walk(ast.parse(raw,filename=path)):
                if isinstance(node,ast.Import):
                    need(all(a.name.split(".")[0] in sys.stdlib_module_names|local for a in node.names))
                elif isinstance(node,ast.ImportFrom):
                    need(node.level==0 and node.module is not None and node.module.split(".")[0] in sys.stdlib_module_names|local)
        elif path.endswith(".mjs"):
            text=raw.decode("utf8")
            need(not re.search(r"\bimport\s*\(",text))
            for line in text.splitlines():
                if re.match(r"\s*import\b",line):
                    m=re.fullmatch(r"\s*import\s+.+?\s+from\s+['\"]([^'\"]+)['\"];\s*",line)
                    need(m is not None)
                    target=m.group(1)
                    need(target in NODE or (re.fullmatch(r"\./[a-zA-Z0-9_.-]+\.mjs",target) and str(Path(path).parent/target[2:]) in files))


def check_pins(files):
    workflow=files[".github/workflows/foundation-docs.yml"].decode()
    actions=re.findall(r"^\s*uses:\s*([^\s#]+)",workflow,re.M)
    need(actions and all(a==ACTION for a in actions))
    need("runs-on: ubuntu-24.04" in workflow)
    compose=json.loads(files["proof/tenant_boundary/deployment.compose.json"])
    need(all(s["image"]==IMAGE and s["pull_policy"]=="never" for s in compose["services"].values()))
    for name in ("run.py","deployment_probe.py"):
        need(IMAGE.encode() in files["proof/tenant_boundary/"+name])


def check_secret_markers(files):
    # Limited high-confidence literal marker scan, not full secret discovery.
    # Never output matched values. Tests assemble synthetic markers in pieces.
    patterns=[rb"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
              rb"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
              rb"\bgithub_pat_[A-Za-z0-9_]{60,}\b",
              rb"\bAKIA[A-Z0-9]{16}\b"]
    for name,raw in files.items():
        if name== "proof/supply_chain/qualification.py":
            continue  # contains the detector's own patterns, not credentials
        need(not any(re.search(p,raw) for p in patterns))


def source_archive(files):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode="w",format=tarfile.USTAR_FORMAT) as tar:
        for name,raw in sorted(files.items()):
            info=tarfile.TarInfo(name)
            info.size=len(raw)
            info.mode=0o644
            info.uid=info.gid=info.mtime=0
            info.uname=info.gname=""
            tar.addfile(info,io.BytesIO(raw))
    return stream.getvalue()


def runtime_inventory():
    tools={}
    for name,args in (("python3",["--version"]),("node",["--version"]),
                      ("openssl",["version"]),("docker",["version","--format","{{.Client.Version}}"]),
                      ("git",["--version"])):
        path=shutil.which(name)
        need(path is not None)
        tools[name]={"version":run(path,*args).decode().strip(),
                     "binary_sha256":digest(Path(path).resolve().read_bytes())}
    tools["compose"]={"version":run("docker","compose","version","--short").decode().strip()}
    return {"platform":platform.machine(),"tools":tools,
            "runner_image":os.environ.get("ImageVersion","unrecorded")}


def sbom(files,runtime,archive_digest):
    components=[{"type":"file","name":name,"bom-ref":name,
                 "hashes":[{"alg":"SHA-256","content":digest(raw)}]} for name,raw in sorted(files.items())]
    components.append({"type":"container","name":"postgres","version":IMAGE.split("@")[1],
                       "bom-ref":"postgres-image","hashes":[{"alg":"SHA-256","content":IMAGE.split(":")[-1]}]})
    for name,entry in sorted(runtime["tools"].items()):
        item={"type":"application","name":name,"version":entry["version"],"bom-ref":"tool:"+name}
        if "binary_sha256" in entry:
            item["hashes"]=[{"alg":"SHA-256","content":entry["binary_sha256"]}]
        components.append(item)
    return canonical({"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
        "metadata":{"component":{"type":"application","name":"CEPHAS CRM disposable proof source",
            "version":archive_digest,"bom-ref":"proof-source"},
            "properties":[{"name":"cephas:inventory-scope","value":"source and directly observed tools only; not container transitive packages"}]},
        "components":components})


def evidence(files,runtime,commit,head):
    need(all(re.fullmatch(r"[0-9a-f]{40}",x) for x in (commit,head)))
    archive=source_archive(files)
    bom=sbom(files,runtime,digest(archive))
    manifest=canonical({"version":1,"scope":"disposable-source-only","commit":commit,"pr_head":head,
        "archive_sha256":digest(archive),"sbom_sha256":digest(bom),"runtime_sha256":digest(canonical(runtime))})
    return archive,bom,manifest


def verify_signature(public,manifest,signature):
    need(type(manifest) is bytes and 0<len(manifest)<=2048 and len(signature)==64)
    with tempfile.TemporaryDirectory() as d:
        d=Path(d)
        (d/"public").write_bytes(public)
        (d/"msg").write_bytes(DOMAIN+manifest)
        (d/"sig").write_bytes(signature)
        run("openssl","pkeyutl","-verify","-pubin","-keyform","DER","-inkey",str(d/"public"),
            "-rawin","-in",str(d/"msg"),"-sigfile",str(d/"sig"))


def synthetic_sign(manifest):
    # No production key, signing approval or claimed trusted CI attestation.
    with tempfile.TemporaryDirectory() as d:
        d=Path(d)
        run("openssl","genpkey","-algorithm","Ed25519","-out",str(d/"key"))
        (d/"key").chmod(0o600)
        public=run("openssl","pkey","-in",str(d/"key"),"-pubout","-outform","DER")
        (d/"msg").write_bytes(DOMAIN+manifest)
        signature=run("openssl","pkeyutl","-sign","-inkey",str(d/"key"),"-rawin","-in",str(d/"msg"))
        verify_signature(public,manifest,signature)
        return public,signature


def verify_evidence(public,manifest,signature,archive,bom,runtime,commit,head):
    verify_signature(public,manifest,signature)
    expected=canonical({"version":1,"scope":"disposable-source-only","commit":commit,"pr_head":head,
        "archive_sha256":digest(archive),"sbom_sha256":digest(bom),"runtime_sha256":digest(canonical(runtime))})
    need(manifest==expected)


def main():
    files=inventory()
    check_imports(files)
    check_pins(files)
    check_secret_markers(files)
    commit=run("git","rev-parse","HEAD").decode().strip()
    head=os.environ.get("PROOF_PR_HEAD",commit)
    runtime=runtime_inventory()
    archive,bom,manifest=evidence(files,runtime,commit,head)
    need((archive,bom,manifest)==evidence(dict(reversed(list(files.items()))),runtime,commit,head))
    public,signature=synthetic_sign(manifest)
    verify_evidence(public,manifest,signature,archive,bom,runtime,commit,head)
    print("SOURCE_QUALIFICATION",manifest.decode(),flush=True)
    print("RUNTIME_INVENTORY",canonical(runtime).decode(),flush=True)
    # Retain non-secret evidence on runner for future separately approved
    # upload/attestation. Current workflow does not publish artefacts.
    with tempfile.TemporaryDirectory() as d:
        for name,raw in (("proof.tar",archive),("sbom.json",bom),("manifest.json",manifest),
                         ("runtime.json",canonical(runtime)),("public.der",public),("signature.bin",signature)):
            (Path(d)/name).write_bytes(raw)
    print("SOURCE_QUALIFICATION_OK",flush=True)


if __name__=="__main__":
    main()
