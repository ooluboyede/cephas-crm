// Read-only isolated staging recovery qualification. No service endpoint.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { EntitlementStore } from './state.mjs';
try{
  if(process.argv.length!==4)throw Error('args');
  const dir=process.argv[2],now=Number(process.argv[3]);
  const cfg=JSON.parse(readFileSync(join(dir,'config.json'),'utf8'));
  if(cfg.issuerProfile!=='current-v1'||cfg.binding.environment!=='staging'||
     cfg.binding.customerCode!=='TEST-A'||cfg.binding.deploymentId!=='TEST-D')throw Error('profile');
  const store=new EntitlementStore(join(dir,'state.sqlite'),{...cfg,keys:new Map(cfg.keys)},()=>now);
  const status=store.inspectRecovery();
  const hash=name=>createHash('sha256').update(readFileSync(join(dir,name))).digest('hex');
  if(status.licenceDigest!==hash('licence.json')||status.snapshotDigest!==hash('snapshot.json'))throw Error('artifacts');
  process.stdout.write(JSON.stringify(status));
}catch{process.exitCode=1;}
