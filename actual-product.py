"""Version-locked public OpenSSH source build and independent ELF inventory comparison.
No SSH connection or network target, no user data. Build steps only for trusted public upstream."""
import hashlib, pathlib,sys,subprocess,urllib.request, tempfile, tarfile, io,json,re,os
import runner
root=pathlib.Path(__file__).parent
url='https://codeload.github.com/openssh/openssh-portable/tar.gz/5e40d7ea67ed844661e51539d169c20f6c8cfc07'
with urllib.request.urlopen(url,timeout=90) as r:b=r.read(8*1024*1024+1)
assert runner.sha(b)=='8929f96a3b412c410e1a5f1d788252e51c44c13233d18529b98b56e00db5703c'
p=root/'native/openssh.tar.gz';p.write_bytes(b)
try:
 subprocess.run(['docker','build','-t','vc-openssh-actual:proof','-f','native/Dockerfile.openssh','native'],check=True)
finally:p.unlink()
subprocess.run(['docker','build','-t','vc-blint-actual:proof','-f','native/Dockerfile.blint','native'],check=True)
def image(tag):return subprocess.check_output(['docker','image','inspect','--format','{{.Id}}',tag],text=True).strip()
product=image('vc-openssh-actual:proof');blint=image('vc-blint-actual:proof')
# No target access. Version and configuration-only invocation in network-none.
def ver():
 return subprocess.run(['docker','run','--rm','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--entrypoint','/stage/usr/local/bin/ssh',product,'-V'],capture_output=True,text=True,check=True).stderr.strip()
version=ver();assert 'OpenSSH_10.7p2' in version,version
# Export staged files from a CREATED, never-started trusted image container.
# No elevated execution and no installed product file-mode alteration.
cid=subprocess.check_output(['docker','create','--network','none','--read-only','--cap-drop','ALL',product,'/bin/false'],text=True).strip()
try:tar=subprocess.check_output(['docker','cp',cid+':/stage/.','-'])
finally:subprocess.run(['docker','rm',cid],check=True,stdout=subprocess.DEVNULL)
assert len(tar)<=64*1024*1024
def stable(v):
 if isinstance(v,dict):return {k:stable(x) for k,x in v.items() if k not in ('timestamp','serialNumber')}
 if isinstance(v,list):return sorted((stable(i) for i in v),key=lambda i:json.dumps(i,sort_keys=True))
 return v
rows=[]
with tarfile.open(fileobj=io.BytesIO(tar),mode='r:') as t,tempfile.TemporaryDirectory() as d:
 for f in t:
  if not f.isfile():continue
  fd=t.extractfile(f)
  if not fd:continue
  data=fd.read()
  if not data.startswith(b'\x7fELF'):continue
  name=pathlib.PurePosixPath(f.name).name
  file=pathlib.Path(d)/'artifact';file.write_bytes(data)
  needed=re.findall(r'\(NEEDED\).*?\[([^\]]+)\]',subprocess.check_output(['readelf','-d',str(file)],text=True))
  report=runner.analyze(name,data,False,{'blint':blint})
  entries=report['bundleForV290']['entries']
  if len(entries)!=1:raise RuntimeError('BLint result missing: '+name)
  raw=json.loads(entries[0]['raw'])
  with file.open('rb') as inp:
   direct=json.loads(runner.cli(runner.container_flags('vc-openssh-direct')+['-i',blint],source=inp,timeout=300))
  same=stable(raw['bom'])==stable(direct['bom']) and raw['inputSha256']==direct['inputSha256']==runner.sha(data)
  found=all(n in json.dumps(raw['bom']) for n in needed)
  row={'file':f.name,'sha256':runner.sha(data),'bytes':len(data),'readelfNeeded':needed,'allNeededPresent':found,'bomEqualOutsideTimestamp':same,'officialBlintExecuted':True,'inputBound':entries[0]['inputSha256']==runner.sha(data)}
  print('VC_SHIPPED_ELF '+json.dumps(row,separators=(',',':')),flush=True);rows.append(row)
assert rows and any(row['file'].endswith('/ssh') for row in rows)
assert all(r['allNeededPresent'] and r['inputBound'] and r['bomEqualOutsideTimestamp'] for r in rows)
print('VC_OPENSSH_PRODUCT '+json.dumps({'product':'OpenSSH 10.7p2','upstreamCommit':'5e40d7ea67ed844661e51539d169c20f6c8cfc07','archiveSha256':runner.sha(b),'versionReadback':version,'runtimeImage':product,'blintImage':blint,'stagedELFCount':len(rows),'readelfParity':True,'directBomParityOutsideTimestamp':True,'clangBuilt':True,'scope':'single configured install-nokeys variant, ELF normalized direct official BLint BOM comparison and independent direct dependency containment; no complete engine/product parity, no SSH network activity'}),flush=True)
