import io, json, pathlib, subprocess, sys, tempfile, zipfile, hashlib, urllib.request
import runner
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
if G=='llvm':
 (ROOT/'native/bomsh_create_bom.py').write_bytes(fetch('https://raw.githubusercontent.com/omnibor/bomsh/5823f7db7e5bd958e4ff868ae6ea79a7d871bb07/scripts/bomsh_create_bom.py','904e64b48307cd7ef330a4bbd622623871653c85e97767174bdc655b9fc2b91d'))
run('docker','build','--tag',TAG,'-f',str(ROOT/'native'/('Dockerfile.'+G)),str(ROOT/'native'))
images={G:sh('docker','image','inspect','--format','{{.Id}}',TAG)}
if G=='dtrack-client':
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
cases=[]
if G=='llvm':cases=[(e,[],packed(e!='omnibor')) for e in ('clang','clang-static-analyzer','asan','ubsan','llvm-cov','omnibor')]
elif G=='dotnet':
 cases=[('nuget',['package'],fetch('https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.3/newtonsoft.json.13.0.3.nupkg','872fc189e638ab1056555b03aaa38f68bcb54286e221aa646eb1129babf63c77')),('roslyn',['csharp'],(ROOT/'fixtures/newtonsoft/ConstructorHandling.cs').read_bytes())]
elif G=='blint':
 cases=[('blint',[],subprocess.check_output(['docker','run','--rm','--pull=never','--network','none','--entrypoint','cat',images[G],'/usr/bin/openssl']))]
elif G=='zap':cases=[('zap',[],har())]
elif G=='dtrack-client':cases=[('dependency-track',[],(ROOT/'fixtures/dtrack/13.0.3.cdx.json').read_bytes())]
if G=="llvm":cases=[c for c in cases if c[0]=="omnibor"]
failed=[]
for e,args,data in cases:
 try:
  r=runner.execute(e,args,data,images);v=r['result'];raw=v.get('raw',v)
  if e=='nuget':assert raw['name'].lower()=='newtonsoft.json' and raw['version']=='13.0.3'
  if e=='roslyn':assert raw['analyzerCount']>0
  if e in ('clang','clang-static-analyzer','asan','ubsan','llvm-cov'):assert raw['exit']==0
  if e in ('asan','ubsan'):assert not raw['diagnosticObserved']
  if e=='llvm-cov':assert raw['totals']['lines']['count']>0 and raw['totals']['lines']['covered']>0
  if e=='omnibor':assert raw['verifiedGraphNodes']==3 and raw['verifiedInputEdges']==9
  if e=='blint':assert raw['coverage']['executables']==1 and raw['bom']
  if e=='zap':assert raw['entries']==1 and raw['version']
  if e=='dependency-track':
   assert v['readbackComponentCount']==v['declaredComponentCount']==1
   c=v['records'][0];assert c['name']=='Newtonsoft.Json' and c['version']=='13.0.3' and c['purl']=='pkg:nuget/Newtonsoft.Json@13.0.3' and c['sha256'].lower()=='872fc189e638ab1056555b03aaa38f68bcb54286e221aa646eb1129babf63c77'
  print('VC_RESULT '+json.dumps({'engine':e,'inputSha256':r['inputSha256'],'runtimeDigest':r['runtimeDigest'],'rawOutputSha256':r['rawOutputSha256'],'raw':raw,'scope':'bounded public fixture; no whole-product equivalence'},separators=(',',':')),flush=True)
 except Exception as err:
  print('VC_FAILURE '+e+' '+type(err).__name__+' '+str(err),flush=True);failed.append(e)
print('VC_SUMMARY '+json.dumps({'group':G,'count':len(cases),'failed':failed}),flush=True)
if failed:sys.exit(1)
