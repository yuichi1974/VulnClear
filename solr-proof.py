"""Actual Solr official distribution, jar-declared unique Maven identity, official offline DTrack ingest/readback. No product launch or network target."""
import pathlib,sys,subprocess,urllib.request,tempfile,hashlib,json,tarfile,zipfile,io,re,collections
import runner
root=pathlib.Path(__file__).parent;pin=json.loads((root/'asset-pin.json').read_text())
with tempfile.TemporaryDirectory() as tmp:
 path=pathlib.Path(tmp)/pin['asset'];h=hashlib.sha256();h512=hashlib.sha512();n=0
 with urllib.request.urlopen(pin['url'],timeout=120) as r,path.open('wb') as out:
  while b:=r.read(1024*1024):
   n+=len(b);assert n<=pin['bytes'];h.update(b);h512.update(b);out.write(b)
 assert n==pin['bytes'] and h.hexdigest()==pin['sha256'] and h512.hexdigest()==pin['officialDigest']
 jars=[]
 with tarfile.open(path,mode='r|*') as t:
  for m in t:
   if not m.isfile() or not m.name.endswith('.jar'):continue
   row={'path':m.name,'bytes':m.size};jars.append(row)
   if m.size>128*1024**2:row['status']='unsupported_size';continue
   data=t.extractfile(m).read();row['sha256']=runner.sha(data)
   try:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
     candidates=set()
     for f in z.infolist():
      if not re.fullmatch(r'META-INF/maven/[^/]+/[^/]+/pom\.properties',f.filename) or f.file_size>16384:continue
      s=z.read(f).decode('utf-8',errors='strict')
      values={}
      for line in s.splitlines():
       match=re.fullmatch(r'(groupId|artifactId|version)=([A-Za-z0-9_.+-]+)',line.strip())
       if match:
        if match[1] in values:raise ValueError('duplicate property')
        values[match[1]]=match[2]
      if set(values)!={'groupId','artifactId','version'}:continue
      g,a,v=values['groupId'],values['artifactId'],values['version']
      if f.filename!=f'META-INF/maven/{g}/{a}/pom.properties':continue
      basename=pathlib.PurePosixPath(m.name).name
      if basename==f'{a}-{v}.jar':candidates.add((g,a,v))
     if len(candidates)==1:
      g,a,v=candidates.pop();row.update(status='selected',group=g,name=a,version=v,purl=f'pkg:maven/{g}/{a}@{v}')
     else:row['status']='unresolved_identity'
   except Exception:row['status']='unresolved_metadata'
 assert len(jars)==324
 by=collections.defaultdict(list)
 for r in jars:
  if r['status']=='selected':by[r['purl']].append(r)
 components=[]
 for purl,rs in sorted(by.items()):
  if len({r['sha256'] for r in rs})!=1:
   for r in rs:r['status']='conflicting_hash'
   continue
  r=rs[0];components.append({'type':'library','group':r['group'],'name':r['name'],'version':r['version'],'purl':purl,'bom-ref':purl,'hashes':[{'alg':'SHA-256','content':r['sha256']}]})
 assert components
 bom={'bomFormat':'CycloneDX','specVersion':'1.5','version':1,'metadata':{'component':{'type':'application','name':'Apache Solr','version':'10.1.0','bom-ref':'solr-product'}},'components':components}
 raw=json.dumps(bom,separators=(',',':')).encode()
 subprocess.run(['docker','build','-t','vc-dtrack:proof','-f','native/Dockerfile.dtrack-client','native'],check=True)
 subprocess.run(['docker','pull',runner.SERVER],check=True)
 def image(tag):return subprocess.check_output(['docker','image','inspect','--format','{{.Id}}',tag],text=True).strip()
 imgs={'dtrack-client':image('vc-dtrack:proof'),'dtrack-server':image(runner.SERVER)}
 result=runner.analyze('solr.cdx.json',raw,False,imgs);entries=(result.get('bundleForV290') or {}).get('entries',[])
 requested={(x['name'],x['version'],x['purl'],x['hashes'][0]['content']) for x in components}
 reports=result['reports'];actual=set()
 if reports and reports[0]['status']=='executed':
  actual={(x.get('name'),x.get('version'),x.get('purl'),x.get('sha256')) for x in reports[0]['result']['records']}
 summary={'product':'Apache Solr 10.1.0','archiveSha256':h.hexdigest(),'jarTotal':len(jars),'jarIdentityStatus':dict(collections.Counter(r['status'] for r in jars)),'uniqueDeclaredComponents':len(requested),'officialReadbackComponents':len(actual),'exactIdentityHashMatch':len(requested&actual),'missing':len(requested-actual),'extra':len(actual-requested),'receiptAccepted':len(entries)==1,'bomSha256':runner.sha(raw),'wholeProductParity':False,'scope':'strict jar-declared Maven identity subset, deduplicated by purl and digest; not a complete product SBOM, no vulnerability feed or product runtime test'}
 print('VC_SOLR_DTRACK '+json.dumps(summary,separators=(',',':')),flush=True)
 print('VC_SOLR_COMPONENTS '+json.dumps({'jars':jars,'components':components},separators=(',',':')),flush=True)
 assert requested==actual and len(entries)==1
