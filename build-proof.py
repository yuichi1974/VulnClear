"""Trusted fixed public source, offline build, compare standalone official BLint and local adapter on the identical actual ELF. No user inputs, no public target."""
import io,json,pathlib,sys,hashlib,urllib.request,subprocess,tarfile,tempfile,re,os
import runner
root=pathlib.Path(__file__).resolve().parent
target=sys.argv[1]; p=json.loads((root/'product-pins.json').read_text())[target]
archive=root/'native/source.tar.gz'; h=hashlib.sha256();n=0
with urllib.request.urlopen('https://codeload.github.com/'+p['repo']+'/tar.gz/'+p['commit'],timeout=120) as r,archive.open('wb') as f:
 while b:=r.read(1024*1024):
  n+=len(b);assert n<=p['bytes'];h.update(b);f.write(b)
assert n==p['bytes'] and h.hexdigest()==p['sha256']
def run(args,**kw):return subprocess.run(args,check=True,**kw)
try:run(['docker','build','--build-arg','PRODUCT='+target,'--build-arg','SOURCE_SHA='+p['sha256'],'-t','vc-product:proof','-f','native/Dockerfile.products','native'])
finally:archive.unlink(missing_ok=True)
run(['docker','build','-t','vc-blint:proof','-f','native/Dockerfile.blint','native'])
def inspect(tag):return subprocess.check_output(['docker','image','inspect','--format','{{.Id}}',tag],text=True).strip()
prod=inspect('vc-product:proof');blint=inspect('vc-blint:proof')
cid=subprocess.check_output(['docker','create','--network','none','--read-only','--cap-drop','ALL',prod,'/bin/false'],text=True).strip()
rows=[]
try:
 with tempfile.TemporaryDirectory() as d:
  tar=pathlib.Path(d)/'stage.tar'
  with tar.open('wb') as out:run(['docker','cp',cid+':/stage/.','-'],stdout=out)
  with tarfile.open(tar) as t:
   for info in t:
    if not info.isfile():continue
    f=t.extractfile(info);head=f.read(4)
    if head!=b'\x7fELF':continue
    row={'file':info.name,'bytes':info.size}
    if info.size>runner.MAX:
     row['status']='unsupported_size';rows.append(row);continue
    data=head+f.read();row['sha256']=runner.sha(data)
    path=pathlib.Path(d)/'elf';path.write_bytes(data)
    need=re.findall(r'\(NEEDED\).*?\[([^\]]+)\]',subprocess.check_output(['readelf','-d',str(path)],text=True))
    integrated=runner.analyze(pathlib.PurePosixPath(info.name).name,data,False,{'blint':blint})
    if not integrated['bundleForV290'] or len(integrated['bundleForV290']['entries'])!=1:
     row['status']='adapter_failed';rows.append(row);continue
    direct=json.loads(subprocess.check_output(['docker','run','--rm','--pull=never','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--memory','2g','--pids-limit','192','--cpus','2','--tmpfs','/tmp:rw,nosuid,nodev,size=512m,mode=1777','-i',blint],input=data,timeout=240))
    receipt=integrated['bundleForV290']['entries'][0];raw=json.loads(receipt['raw'])
    def stable(v):
     if isinstance(v,dict):return {k:stable(x) for k,x in v.items() if k not in ('timestamp','serialNumber','bom-ref','uuid','ref','dependsOn')}
     if isinstance(v,list):return sorted((stable(x) for x in v),key=lambda x:json.dumps(x,sort_keys=True))
     return v
    row.update(status='measured',sameInput=raw['inputSha256']==direct['inputSha256']==row['sha256'],stableBomEqual=stable(raw['bom'])==stable(direct['bom']),readelfNeeded=need,directDependencyContained=all(x in json.dumps(raw['bom']) for x in need),scope='stable BOM content, excludes generated IDs and dependency edges; not total equivalence')
    rows.append(row)
finally:run(['docker','rm',cid],stdout=subprocess.DEVNULL)
print('VC_ACTUAL_BUILD '+json.dumps({'product':target,'sourceSha256':p['sha256'],'commit':p['commit'],'productImage':prod,'engineImage':blint,'rows':rows,'wholeProductParity':False,'scope':'configured component build, ELF files in staged install; no execution of product against targets'},separators=(',',':')),flush=True)
assert rows and any(r['status']=='measured' for r in rows)
assert all(r['sameInput'] and r['stableBomEqual'] and r['directDependencyContained'] for r in rows if r['status']=='measured')
