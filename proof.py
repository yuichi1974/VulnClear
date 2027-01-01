import io, json, pathlib, subprocess, sys, tempfile, zipfile, hashlib, urllib.request
import runner
import http.client,re,base64,contextlib
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from functools import partial
from threading import Thread
ROOT=pathlib.Path(__file__).resolve().parent
G=sys.argv[1]
def sh(*args):
 return subprocess.check_output(args).decode().strip()
def run(*args):
 subprocess.run(args,check=True)
def get(url):
 with urllib.request.urlopen(url,timeout=90) as r:return r.read(8*1024*1024+1)
def fetch(url,hash):
 d=get(url); assert runner.sha(d)==hash;return d
TAG='vc-native-proof:'+G
images={}
for group in (['llvm','dotnet','blint','zap','dtrack-client'] if G=='all' else [G]):
 if group=='llvm':
  (ROOT/'native/bomsh_create_bom.py').write_bytes(fetch('https://raw.githubusercontent.com/omnibor/bomsh/5823f7db7e5bd958e4ff868ae6ea79a7d871bb07/scripts/bomsh_create_bom.py','904e64b48307cd7ef330a4bbd622623871653c85e97767174bdc655b9fc2b91d'))
 tag='vc-native-proof:'+group
 run('docker','build','--tag',tag,'-f',str(ROOT/'native'/('Dockerfile.'+group)),str(ROOT/'native'))
 images[group]=sh('docker','image','inspect','--format','{{.Id}}',tag)
 if group=='dtrack-client':
  run('docker','pull',runner.SERVER);images['dtrack-server']=sh('docker','image','inspect','--format','{{.Id}}',runner.SERVER)
def packed(harness):
 out=io.BytesIO()
 with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as z:
  for p in sorted((ROOT/'fixtures/nanopb').iterdir()):
   if p.name=='harness.c' and not harness:continue
   i=zipfile.ZipInfo(p.name,date_time=(2020,1,1,0,0,0));z.writestr(i,p.read_bytes())
 return out.getvalue()
def har():
 class H(SimpleHTTPRequestHandler):
  def log_message(self,*a):pass
 s=ThreadingHTTPServer(('127.0.0.1',0),partial(H,directory=str(ROOT/'fixtures/newtonsoft')))
 Thread(target=s.serve_forever,daemon=True).start()
 url=f'http://127.0.0.1:{s.server_port}/LICENSE.txt'
 try:
  with urllib.request.urlopen(url) as r:
   body=r.read();headers=[{'name':k,'value':v} for k,v in r.headers.items()]
 finally:s.shutdown();s.server_close()
 ent={'startedDateTime':'2027-01-01T00:00:00.000Z','time':1,'request':{'method':'GET','url':url,'httpVersion':'HTTP/1.1','cookies':[],'headers':[{'name':'Host','value':url.split('/')[2]}],'queryString':[],'headersSize':-1,'bodySize':0},'response':{'status':200,'statusText':'OK','httpVersion':'HTTP/1.0','cookies':[],'headers':headers,'content':{'size':len(body),'mimeType':'text/plain','text':body.decode()},'redirectURL':'','headersSize':-1,'bodySize':len(body)},'cache':{},'timings':{'send':0,'wait':1,'receive':0}}
 return json.dumps({'log':{'version':'1.2','creator':{'name':'Public proof','version':'1'},'entries':[ent]}}).encode()

# New integration proof: exercise actual file upload, not the execute() function in isolation.
cases=[]
if G in ('llvm','all'):cases+=[('nanopb-full-core.csrc.zip',packed(True),True,{'clang','clang-static-analyzer','asan','ubsan','llvm-cov','omnibor'})]
if G in ('dotnet','all'):
 cases+=[('newtonsoft.json.13.0.3.nupkg',fetch('https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg','872fc189e638ab1056555b03aaa38f68bcb54286e221aa646eb1129babf63c77'),False,{'nuget'}),('ConstructorHandling.cs',(ROOT/'fixtures/newtonsoft/ConstructorHandling.cs').read_bytes(),False,{'roslyn'})]
if G in ('blint','all'):cases+=[('openssl',subprocess.check_output(['docker','run','--rm','--pull=never','--network','none','--entrypoint','cat',images['blint'],'/usr/bin/openssl']),False,{'blint'})]
if G in ('zap','all'):cases+=[('recorded.har',har(),False,{'zap'})]
if G in ('dtrack-client','all'):
 # Two actual package releases, deliberately distinct PURLs, in a controlled SBOM.
 bom=json.loads((ROOT/'fixtures/dtrack/13.0.3.cdx.json').read_bytes())
 second=fetch('https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.4/newtonsoft.json.13.0.4.nupkg','f09081d457405baf35a973fa0c50d6bf272ed683f2568c5a620a49da952f6529')
 bom['components'].append({'type':'library','name':'Newtonsoft.Json','version':'13.0.4','bom-ref':'package-2','purl':'pkg:nuget/Newtonsoft.Json@13.0.4','hashes':[{'alg':'SHA-256','content':runner.sha(second)}]})
 bom['dependencies'][0]['dependsOn'].append('package-2')
 cases+=[('multi.cdx.json',json.dumps(bom,separators=(',',':')).encode(),False,{'dependency-track'})]
# Only immutable local image IDs, dummy absent IDs for non-applicable groups.
groups=set(runner.GROUP.values())|{'dtrack-server'}
images={k:images.get(k,'sha256:'+'0'*64) for k in groups}
with tempfile.TemporaryDirectory() as t:
 p=pathlib.Path(t)/'images.json';p.write_text(json.dumps(images))
 child=subprocess.Popen([sys.executable,str(ROOT/'runner.py'),'--images',str(p),'--allow-dynamic'],stdout=subprocess.PIPE,text=True)
 try:
  url=child.stdout.readline().strip();port=int(url.split(':')[-1].strip('/'));origin=url.rstrip('/')
  def request(method,path,body=None,headers=None):
   c=http.client.HTTPConnection('127.0.0.1',port,timeout=720)
   try:
    c.request(method,path,body=body,headers=headers or {})
    r=c.getresponse();return r.status,r.read()
   finally:c.close()
  status,page=request('GET','/');assert status==200
  token=re.search("'X-VC-Token':'([^']+)'",page.decode())[1]
  assert request('POST','/analyze',b'x',{'Origin':'https://untrusted.invalid','X-VC-Token':token,'X-VC-Name':'x.c'})[0]==403
  assert request('POST','/analyze',b'x',{'Origin':origin,'X-VC-Token':'wrong','X-VC-Name':'x.c'})[0]==403
  assert request('POST','/analyze',b'x',{'Origin':origin,'X-VC-Token':token,'X-VC-Name':'../x.c'})[0]==400
  if G=='all':
   from batch_input import MAX_ARCHIVE
   archive=io.BytesIO()
   with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED) as z:
    for name,data,_,_ in cases:z.writestr(name,data)
   payload=archive.getvalue();assert len(payload)<=MAX_ARCHIVE
   hdr={'Origin':origin,'X-VC-Token':token,'X-VC-Name':'all.vc-input.zip','X-VC-Dynamic':'yes'}
   status,body=request('POST','/analyze-batch',payload,hdr);assert status==200,(status,body[:300])
   result=json.loads(body)
   print('VC_BATCH_STATUS '+json.dumps({k:result[k] for k in ('files','allApplicableSuccessful','plannedEngines','executedEngines','notRun','cloudExecution','wholeProductParity')}),flush=True)
   assert result['sourceSha256']==runner.sha(payload)
   assert result['allApplicableSuccessful'] and not result['notRun'] and set(result['executedEngines'])==set(runner.ALL)
   assert result['cloudExecution'] is False and result['wholeProductParity'] is False
   entries=result['bundleForV290']['entries'];assert len(entries)==11 and {e['engine'] for e in entries}==set(runner.ALL)
   original={runner.sha(data) for _,data,_,_ in cases}|{runner.sha(base64.b64decode(b,validate=True)) for b in result['additionalOriginalsBase64'].values()}
   assert all(e['inputSha256'] in original for e in entries)
   for e in entries:print('VC_BATCH_ENTRY '+json.dumps(e,separators=(',',':')),flush=True)
   print('VC_BATCH_SUMMARY '+json.dumps({'inputs':len(cases),'officialEngines':len(entries),'sourceSha256':runner.sha(payload),'oneHttpUpload':True,'scope':'public fixtures only and authorized nanopb dynamic harness; not full product parity'}),flush=True)
   sys.exit(0)
  for name,data,dynamic,expected in cases:
   status,body=request('POST','/analyze',data,{'Origin':origin,'X-VC-Token':token,'X-VC-Name':name,'X-VC-Dynamic':'yes' if dynamic else 'no'})
   assert status==200,(status,body[:500])
   result=json.loads(body);assert result['cloudExecution'] is False and result['wholeProductParity'] is False
   assert result['sourceSha256']==runner.sha(data)
   print('VC_STATUS '+json.dumps([(x['engine'],x['status']) for x in result['reports']]),flush=True)
   assert {x['engine'] for x in result['reports'] if x['status']=='executed'}==expected
   assert set(result['notRun'])==set(runner.ALL)-expected
   assert not result['normalizationUnsupported']
   bundle=result['bundleForV290'];assert {e['engine'] for e in bundle['entries']}==expected
   orig_hashes={runner.sha(data)}|{runner.sha(base64.b64decode(b,validate=True)) for b in result['additionalOriginalsBase64'].values()}
   assert all(e['inputSha256'] in orig_hashes for e in bundle['entries'])
   for e in bundle['entries']:
    r=json.loads(e['raw']);en=e['engine']
    if en=='dependency-track':assert len(r['records'])==2 and {x['version'] for x in r['records']}=={'13.0.3','13.0.4'}
    if en=='nuget':assert r['name']=='Newtonsoft.Json' and r['version']=='13.0.3'
    if en=='roslyn':assert r['analyzerCount']>0
    if en in {'clang','clang-static-analyzer','asan','ubsan','llvm-cov'}:assert r['exit']==0
    if en in {'asan','ubsan'}:assert not r['diagnosticObserved']
    if en=='llvm-cov':assert r['totals']['lines']['covered']>0
    if en=='omnibor':assert r['verifiedGraphNodes']==5
    if en=='blint':assert r['coverage']['executables']==1
    if en=='zap':assert r['entries']==1
    print('VC_E2E '+json.dumps({'entry':e,'inputName':name,'originalSha256':runner.sha(data),'matchedOriginalSha256':e['inputSha256']},separators=(',',':')),flush=True)
  print('VC_E2E_SUMMARY '+json.dumps({'group':G,'inputs':len(cases),'passedEngines':sum(len(c[3]) for c in cases),'loopbackHttp':True,'rejectedOriginTokenTraversal':True,'scope':'public fixtures and full nanopb C runtime source, not VSB10 whole-product equivalence'}),flush=True)
 finally:
  child.terminate();child.wait(timeout=5)
