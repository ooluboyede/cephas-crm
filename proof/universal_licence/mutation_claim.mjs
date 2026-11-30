// Trusted, disposable operator-side verifier; no application-facing endpoint.
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {verifyCurrentLicence,verifyCurrentSnapshot} from './current_issuer.mjs';
import {DatabaseSync} from 'node:sqlite';
import {allowsCapability} from './validator.mjs';
try{
  if(process.argv.length!==4)throw Error('arguments');
  const dir=process.argv[2],mode=process.argv[3];
  if(!['initial','revoked','current'].includes(mode))throw Error('mode');
  const cfg=JSON.parse(readFileSync(join(dir,'config.json'),'utf8'));
  if(cfg.issuerProfile!=='current-v1'||cfg.binding.environment!=='staging'||
     cfg.binding.customerCode!=='TEST-A'||cfg.binding.deploymentId!=='TEST-D')throw Error('scope');
  const raw=readFileSync(join(dir,'licence.json'));
  let snapshot=readFileSync(join(dir,mode==='revoked'?'revoked.json':'snapshot.json'));
  const now=Date.now(), keys=new Map(cfg.keys);
  let prior=null,previousTime=0;
  if(mode==='current'){
    const db=new DatabaseSync(join(dir,'state.sqlite'),{readOnly:true});
    try{
      const row=db.prepare('SELECT licence,licence_digest,snapshot,snapshot_digest,observed FROM authority WHERE id=1').get();
      const hash=b=>createHash('sha256').update(b).digest('hex');
      if(!row||!Buffer.from(row.licence).equals(raw)||hash(raw)!==row.licence_digest||
         !row.snapshot||hash(row.snapshot)!==row.snapshot_digest||
         !Number.isSafeInteger(row.observed)||row.observed>now)throw Error('state');
      previousTime=row.observed;
      const generated=Date.parse(JSON.parse(snapshot.toString('utf8')).payload.generatedAt);
      prior=verifyCurrentSnapshot(snapshot,keys,{...cfg.binding,now:generated,previousTime:0});
      snapshot=Buffer.from(row.snapshot);
    }finally{db.close();}
  }
  const licence=verifyCurrentLicence(raw,keys,{...cfg.binding,now,previousTime},cfg.policy,snapshot,prior);
  if(!allowsCapability(licence,'module','contact_management')||licence.graceActive)throw Error('capability');
  const p=JSON.parse(snapshot.toString('utf8')).payload;
  const expiry=Math.min(licence.expiresAt,Date.parse(p.expiresAt));
  process.stdout.write(JSON.stringify({licence:createHash('sha256').update(raw).digest('hex'),
    snapshot:createHash('sha256').update(snapshot).digest('hex'),cap:licence.limits.transactions,expiry}));
}catch{process.exitCode=1;}
