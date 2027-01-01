"""Trusted fixed public sources, offline configured build, no product execution. Full produced ELF inventory, bounded adapter vs official direct BLint."""
import pathlib,sys,subprocess,urllib.request,hashlib,json,tempfile,tarfile,re
import runner
root=pathlib.Path(__file__).parent;target=sys.argv[1];pin=json.loads((root/'product-pins.json').read_text())[target];a=root/'native/source.tar.gz';h=hashlib.sha256();n=0
try:
 with urllib.request.urlopen('https://codeload.github.com/'+pin['repo']+'/tar.gz/'+pin['commit'],timeout=120) as r,a.open('wb') as f:
  while b:=r.read(1024*1024):
   n+=len(b);assert n<=pin['bytes'];h.update(b);f.write(b)
 assert n==pin['bytes'] and h.hexdigest()==pin['sha256']
 subprocess.run(['docker','build','--build-arg','PRODUCT='+target,'--build-arg','SOURCE_SHA='+pin['sha256'],'--build-arg','SOURCE_COMMIT='+pin['commit'],'-t','vc-real:proof','-f','native/Dockerfile.products','native'],check=True)
finally:a.unlink(missing_ok=True)
subprocess.run(['docker','build','-t','vc-real-blint:proof','-f','native/Dockerfile.blint','native'],check=True)
def image(tag):return subprocess.check_output(['docker','image','inspect','--format','{{.Id}}',tag],text=True).strip()
prod=image('vc-real:proof');ref=image('vc-real-blint:proof')
def stable(v):
 if isinstance(v,dict):return {k:stable(x) for k,x in v.items() if k not in ('timestamp','serialNumber')}
 if isinstance(v,list):return sorted((stable(i) for i in v),key=lambda i:json.dumps(i,sort_keys=True))
 return v
cid=subprocess.check_output(['docker','create','--network','none','--read-only','--cap-drop','ALL',prod,'/bin/false'],text=True).strip()
rows=[]
try:
 with tempfile.TemporaryDirectory() as t:
  d=pathlib.Path(t);archive=d/'staged.tar'
  with archive.open('wb') as f:subprocess.run(['docker','cp',cid+':/stage/.','-'],stdout=f,check=True)
  with tarfile.open(archive) as tf:
   for m in tf:
    if not m.isfile():continue
    f=tf.extractfile(m);head=f.read(4)
    if head!=b'\x7fELF':continue
    row={'name':m.name,'bytes':m.size};rows.append(row)
    if m.size>runner.MAX_ELF:row['status']='unsupported_size';continue
    p=d/'artifact.elf';mh=hashlib.sha256()
    with p.open('wb') as out:
     out.write(head);mh.update(head)
     while b:=f.read(1024*1024):out.write(b);mh.update(b)
    try:
     with p.open('rb') as inp:r=runner.analyze_elf_stream(inp,m.size,'artifact.elf',{'blint':ref})
     raw=json.loads(r['bundleForV290']['entries'][0]['raw'])
     with p.open('rb') as inp:direct=json.loads(runner.cli(runner.container_flags('vc-real-direct')+['-i',ref],source=inp,timeout=300))
     needed=re.findall(r'\(NEEDED\).*?\[([^\]]+)\]',subprocess.check_output(['readelf','-d',str(p)],text=True,stderr=subprocess.DEVNULL))
     row.update(status='measured',sha256=mh.hexdigest(),sameInput=mh.hexdigest()==raw['inputSha256']==direct['inputSha256'],bomEqualOutsideTimestamp=stable(raw['bom'])==stable(direct['bom']),directDependencyContained=all(x in json.dumps(raw['bom']) for x in needed))
    except Exception as e:row.update(status='unresolved',error=type(e).__name__)
    finally:p.unlink(missing_ok=True);runner.cleanup('vc-real-direct')
    print('VC_REAL_ELF '+json.dumps(row,separators=(',',':')),flush=True)
finally:subprocess.run(['docker','rm',cid],check=True,stdout=subprocess.DEVNULL)
passed=sum(r['status']=='measured' and r['sameInput'] and r['bomEqualOutsideTimestamp'] and r['directDependencyContained'] for r in rows)
print('VC_REAL_SUMMARY '+json.dumps({'product':target,'sourceSha256':pin['sha256'],'sourceCommit':pin['commit'],'productImage':prod,'engineImage':ref,'elfTotal':len(rows),'passed':passed,'wholeProductParity':False,'scope':'configured build target ELF inventory only; no whole-product or variant equivalence'},separators=(',',':')),flush=True)
assert rows and passed==len(rows)
