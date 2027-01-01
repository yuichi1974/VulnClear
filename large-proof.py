"""Actual official distribution ELF over former 8 MiB limit. Local bounded streaming, no product execution."""
import pathlib,sys,subprocess,urllib.request,hashlib,json,tempfile,tarfile,re,http.client
import runner
root=pathlib.Path(__file__).parent;target=sys.argv[1];pin=json.loads((root/'asset-pins.json').read_text())[target]
subprocess.run(['docker','build','-t','vc-large-blint:proof','-f','native/Dockerfile.blint','native'],check=True)
ref=subprocess.check_output(['docker','image','inspect','--format','{{.Id}}','vc-large-blint:proof'],text=True).strip()
def submit(path,size):
 with tempfile.TemporaryDirectory() as td:
  config=pathlib.Path(td)/'images.json';config.write_text(json.dumps({k:ref if k=='blint' else 'sha256:'+'0'*64 for k in ('blint','llvm','dotnet','zap','dtrack-client','dtrack-server')}))
  child=subprocess.Popen([sys.executable,str(root/'runner.py'),'--images',str(config)],stdout=subprocess.PIPE,text=True)
  try:
   origin=child.stdout.readline().strip().rstrip('/');port=int(origin.rsplit(':',1)[1])
   c=http.client.HTTPConnection('127.0.0.1',port,timeout=600);c.request('GET','/');r=c.getresponse();page=r.read().decode();assert r.status==200;c.close()
   token=re.search("'X-VC-Token':'([^']+)'",page)[1]
   with path.open('rb') as body:
    c=http.client.HTTPConnection('127.0.0.1',port,timeout=600);c.request('POST','/analyze-elf',body=body,headers={'Content-Length':str(size),'Origin':origin,'X-VC-Token':token,'X-VC-Name':'artifact.elf'})
    r=c.getresponse();payload=r.read();assert r.status==200,(r.status,payload[:100]);c.close()
   return json.loads(payload)
  finally:child.terminate();child.wait(timeout=5);child.stdout.close()
def stable(v):
 if isinstance(v,dict):return {k:stable(x) for k,x in v.items() if k not in ('timestamp','serialNumber')}
 if isinstance(v,list):return sorted((stable(x) for x in v),key=lambda x:json.dumps(x,sort_keys=True))
 return v
with tempfile.TemporaryDirectory() as td:
 d=pathlib.Path(td);a=d/pin['asset'];h=hashlib.sha256();n=0
 with urllib.request.urlopen(pin['url'],timeout=120) as r,a.open('wb') as f:
  while b:=r.read(1024*1024):
   n+=len(b);assert n<=pin['bytes'];h.update(b);f.write(b)
 assert n==pin['bytes'] and h.hexdigest()==pin['sha256']
 expected={x['name']:x['size'] for x in pin['expectedLarge']};rows=[]
 def process(t):
  for m in t:
   if not m.isfile() or m.name not in expected:continue
   assert m.size==expected[m.name] and m.size<=runner.MAX_ELF
   row={'name':m.name,'bytes':m.size}
   f=t.extractfile(m)
   p=d/'elf';memberHash=hashlib.sha256()
   with p.open('wb') as out:
    while b:=f.read(1024*1024):memberHash.update(b);out.write(b)
   try:
    res=submit(p,m.size)
    raw=json.loads(res['bundleForV290']['entries'][0]['raw'])
    with p.open('rb') as inp:direct=json.loads(runner.cli(runner.container_flags('vc-large-direct')+['-i',ref],source=inp,timeout=300))
    needed=re.findall(r'\(NEEDED\).*?\[([^\]]+)\]',subprocess.check_output(['readelf','-d',str(p)],text=True,stderr=subprocess.DEVNULL))
    row.update(status='measured',sha256=memberHash.hexdigest(),sameInput=memberHash.hexdigest()==raw['inputSha256']==direct['inputSha256'],bomEqualOutsideTimestamp=stable(raw['bom'])==stable(direct['bom']),directDependencyContained=all(x in json.dumps(raw['bom']) for x in needed))
   except Exception as e:row.update(status='unresolved',error=type(e).__name__)
   finally:p.unlink(missing_ok=True);runner.cleanup('vc-large-direct')
   rows.append(row);print('VC_LARGE_ELF '+json.dumps(row,separators=(',',':')),flush=True)
 if pin['asset'].endswith('.deb'):
  proc=subprocess.Popen(['dpkg-deb','--fsys-tarfile',str(a)],stdout=subprocess.PIPE)
  with tarfile.open(fileobj=proc.stdout,mode='r|') as t:process(t)
  assert proc.wait()==0
 else:
  with tarfile.open(a,mode='r|*') as t:process(t)
 assert {r['name'] for r in rows}==set(expected)
 passed=sum(r['status']=='measured' and r['sameInput'] and r['bomEqualOutsideTimestamp'] and r['directDependencyContained'] for r in rows)
 print('VC_LARGE_SUMMARY '+json.dumps({'target':target,'archiveSha256':h.hexdigest(),'expected':len(expected),'passed':passed,'wholeProductParity':False,'scope':'large ELF direct engine and streaming adapter only; no execution, no cloud'},separators=(',',':')),flush=True)
 assert passed==len(expected)
