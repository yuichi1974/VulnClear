"""Official, digest-locked public Linux release artifact; compare the local engine adapter with the direct official BLint API. No executable launched."""
import pathlib,sys,subprocess,urllib.request,hashlib,json,tempfile,tarfile,re,os
import runner
root=pathlib.Path(__file__).parent
product=sys.argv[1];pin=json.loads((root/'asset-pins.json').read_text())[product]
def run(args,**kw):return subprocess.run(args,check=True,**kw)
run(['docker','build','-t','vc-blint:proof','-f','native/Dockerfile.blint','native'])
ref=subprocess.check_output(['docker','image','inspect','--format','{{.Id}}','vc-blint:proof'],text=True).strip()
def stable(v):
 # Only nonsemantic generation metadata is omitted; edges are retained; differing IDs are not treated as equality.
 if isinstance(v,dict):return {k:stable(x) for k,x in v.items() if k not in ('timestamp','serialNumber')}
 if isinstance(v,list):return sorted((stable(x) for x in v),key=lambda x:json.dumps(x,sort_keys=True))
 return v
with tempfile.TemporaryDirectory() as d:
 d=pathlib.Path(d);archive=d/pin['asset'];h=hashlib.sha256();n=0
 with urllib.request.urlopen(pin['url'],timeout=120) as r,archive.open('wb') as f:
  while b:=r.read(1024*1024):
   n+=len(b);assert n<=pin['bytes'];h.update(b);f.write(b)
 assert n==pin['bytes'] and h.hexdigest()==pin['sha256']
 rows=[];expected={x['name']:x for x in pin['elf']}
 def process(t):
  for m in t:
   if not m.isfile():continue
   f=t.extractfile(m)
   head=f.read(4)
   if head!=b'\x7fELF':continue
   r={'name':m.name,'bytes':m.size};assert m.name in expected and m.size==expected[m.name]['size']
   if m.size>runner.MAX:r['status']='unsupported_size'
   else:
    data=head+f.read();digest=runner.sha(data);assert digest==expected[m.name]['sha256'];r['sha256']=digest
    try:
     # Use compatible safe generated name, raw content digest retained in evidence.
     p=d/'analysis.elf';p.write_bytes(data)
     needed=re.findall(r'\(NEEDED\).*?\[([^\]]+)\]',subprocess.check_output(['readelf','-d',str(p)],text=True,stderr=subprocess.DEVNULL))
     res=runner.analyze('analysis.elf',data,False,{'blint':ref})
     entry=res['bundleForV290']['entries'][0];raw=json.loads(entry['raw'])
     direct=json.loads(subprocess.check_output(['docker','run','--rm','--pull=never','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--memory','2g','--pids-limit','192','--cpus','2','--tmpfs','/tmp:rw,nosuid,nodev,size=512m,mode=1777','-i',ref],input=data,timeout=240))
     equal=stable(raw['bom'])==stable(direct['bom'])
     r.update(status='measured',sameInput=raw['inputSha256']==direct['inputSha256']==digest,bomEqualOutsideTimestamp=equal,readelfNeeded=needed,directDependencyContained=all(x in json.dumps(raw['bom']) for x in needed))
    except Exception as e:r.update(status='unresolved',error=type(e).__name__)
   rows.append(r)
   print('VC_DIST_ELF '+json.dumps(r,separators=(',',':')),flush=True)
 if pin['asset'].endswith('.deb'):
  proc=subprocess.Popen(['dpkg-deb','--fsys-tarfile',str(archive)],stdout=subprocess.PIPE)
  with tarfile.open(fileobj=proc.stdout,mode='r|') as t:process(t)
  assert proc.wait()==0
 else:
  with tarfile.open(archive,mode='r|*') as t:process(t)
 assert len(rows)==len(expected) and len({r['name'] for r in rows})==len(expected)
 measured=[r for r in rows if r['status']=='measured'];matched=[r for r in measured if r['sameInput'] and r['bomEqualOutsideTimestamp'] and r['directDependencyContained']]
 print('VC_DIST_ELF_SUMMARY '+json.dumps({'product':product,'archiveSha256':h.hexdigest(),'image':ref,'expectedElf':len(expected),'measured':len(measured),'matched':len(matched),'unsupportedSize':sum(r['status']=='unsupported_size' for r in rows),'unresolved':sum(r['status']=='unresolved' for r in rows),'wholeProductParity':False,'scope':'all ELF entries within existing input limit; official direct engine comparison without ignoring relationship edges; unsupported and unresolved remain separate'},separators=(',',':')),flush=True)
 assert measured and len(measured)==len(matched) and not any(r['status']=='unresolved' for r in rows)
