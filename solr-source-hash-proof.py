"""Use pinned upstream Gradle checksum metadata only; never infer Maven coordinates from a filename."""
import pathlib,sys,json,hashlib,urllib.request,tempfile,tarfile,xml.etree.ElementTree as ET,collections,re,subprocess
import runner
ROOT=pathlib.Path(__file__).parent
pin=json.loads((ROOT/'source-pin.json').read_text())
distribution=json.loads((ROOT/'asset-pin.json').read_text())
jars=json.loads((ROOT/'verified-jar-inventory.json').read_text())
assert len(jars)==324 and all(re.fullmatch('[0-9a-f]{64}',r['sha256']) for r in jars)
with tempfile.TemporaryDirectory() as t:
 p=pathlib.Path(t)/'source.tgz';h=hashlib.sha256();n=0
 with urllib.request.urlopen('https://codeload.github.com/'+pin['repo']+'/tar.gz/'+pin['commit'],timeout=120) as r,p.open('wb') as f:
  while b:=r.read(1024*1024):n+=len(b);assert n<=pin['bytes'];h.update(b);f.write(b)
 assert n==pin['bytes'] and h.hexdigest()==pin['sha256']
 metadata=[]
 with tarfile.open(p,mode='r|*') as tf:
  for m in tf:
   if m.isfile() and m.name.endswith('/gradle/verification-metadata.xml') and m.size<=32*1024*1024:
    d=tf.extractfile(m).read();assert len(d)==m.size;metadata.append((m.name,d))
 print('VC_SOLR_SOURCE_METADATA '+json.dumps({'files':[{'path':n,'sha256':runner.sha(b)} for n,b in metadata],'sourceSha256':pin['sha256']}),flush=True)
 candidates=collections.defaultdict(set)
 for name,data in metadata:
  if b'<!DOCTYPE' in data.upper() or b'<!ENTITY' in data.upper():raise ValueError('unexpected XML declarations')
  xml=ET.fromstring(data)
  for c in xml.iter():
   if c.tag.split('}')[-1]!='component':continue
   g,a,v=(c.get(k,'') for k in ('group','name','version'))
   if not all(re.fullmatch(r'[A-Za-z0-9_.+-]+',x) for x in (g,a,v)):continue
   for art in c:
    if art.tag.split('}')[-1]!='artifact' or not art.get('name','').endswith('.jar'):continue
    for digest in art:
     if digest.tag.split('}')[-1]=='sha256' and re.fullmatch('[a-fA-F0-9]{64}',digest.get('value','')):
      candidates[(digest.get('value').lower(),art.get('name'))].add((g,a,v))
 newly=[]
 for row in jars:
  match=candidates[(row['sha256'],pathlib.PurePosixPath(row['path']).name)]
  if len(match)!=1:continue
  g,a,v=next(iter(match))
  if row.get('status')=='selected':
   assert (row['group'],row['name'],row['version'])==(g,a,v),'conflicting independent identity'
  elif row.get('status')=='unresolved_identity':
   row.update(status='source_checksum_matched',group=g,name=a,version=v,purl=f'pkg:maven/{g}/{a}@{v}')
   newly.append(row)
 for row in newly:print('VC_SOLR_NEW_ID '+json.dumps(row,separators=(',',':')),flush=True)
 print('VC_SOLR_SOURCE_SUMMARY '+json.dumps({'distributionSha256':distribution['sha256'],'sourceSha256':pin['sha256'],'exactNewMatches':len(newly),'statuses':dict(collections.Counter(x['status'] for x in jars)),'candidateChecksumCount':len(candidates),'wholeProductParity':False}),flush=True)
 if not newly:sys.exit(0)
 by=collections.defaultdict(list)
 for r in jars:
  if r['status'] in ('selected','source_checksum_matched'):by[r['purl']].append(r)
 components=[]
 for purl,rs in sorted(by.items()):
  if len({r['sha256'] for r in rs})!=1:raise ValueError('same Maven identity different bytes')
  r=rs[0];components.append({'type':'library','group':r['group'],'name':r['name'],'version':r['version'],'purl':purl,'bom-ref':purl,'hashes':[{'alg':'SHA-256','content':r['sha256']}]})
 raw=json.dumps({'bomFormat':'CycloneDX','specVersion':'1.5','version':1,'metadata':{'component':{'type':'application','name':'Apache Solr','version':'10.1.0','bom-ref':'solr-product'}},'components':components},separators=(',',':')).encode()
 subprocess.run(['docker','build','-t','vc-dtrack:proof','-f','native/Dockerfile.dtrack-client','native'],check=True)
 subprocess.run(['docker','pull',runner.SERVER],check=True)
 def image(tag):return subprocess.check_output(['docker','image','inspect','--format','{{.Id}}',tag],text=True).strip()
 result=runner.analyze('solr.cdx.json',raw,False,{'dtrack-client':image('vc-dtrack:proof'),'dtrack-server':image(runner.SERVER)})
 expected={(c['purl'],c['name'],c['version'],c['hashes'][0]['content']) for c in components}
 actual={(c['purl'],c['name'],c['version'],c['sha256']) for c in result['reports'][0]['result']['records']}
 assert actual==expected and len(result['bundleForV290']['entries'])==1
 print('VC_SOLR_DTRACK_EXTENDED '+json.dumps({'uniqueExactIdentities':len(expected),'readbackCount':len(actual),'newJarMatches':len(newly),'bomSha256':runner.sha(raw),'wholeProductParity':False}),flush=True)
