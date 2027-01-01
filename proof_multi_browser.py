import io, json, pathlib, subprocess, sys, tempfile, zipfile, hashlib, urllib.request
import runner
import http.client,re,base64,contextlib
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from functools import partial
from threading import Thread
ROOT=pathlib.Path(__file__).resolve().parent
G="all"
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
if False:cases+=[('openssl',subprocess.check_output(['docker','run','--rm','--pull=never','--network','none','--entrypoint','cat',images['blint'],'/usr/bin/openssl']),False,{'blint'})]
if G in ('zap','all'):cases+=[('recorded.har',har(),False,{'zap'})]
if G in ('dtrack-client','all'):
 # Two actual package releases, deliberately distinct PURLs, in a controlled SBOM.
 bom=json.loads((ROOT/'fixtures/dtrack/13.0.3.cdx.json').read_bytes())
 second=fetch('https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.4/newtonsoft.json.13.0.4.nupkg','f09081d457405baf35a973fa0c50d6bf272ed683f2568c5a620a49da952f6529')
 bom['components'].append({'type':'library','name':'Newtonsoft.Json','version':'13.0.4','bom-ref':'package-2','purl':'pkg:nuget/Newtonsoft.Json@13.0.4','hashes':[{'alg':'SHA-256','content':runner.sha(second)}]})
 bom['dependencies'][0]['dependsOn'].append('package-2')
 cases+=[('multi.cdx.json',json.dumps(bom,separators=(',',':')).encode(),False,{'dependency-track'})]

from playwright.sync_api import sync_playwright
manifest=ROOT/'multi-images.json';manifest.write_text(json.dumps(images));child=subprocess.Popen([sys.executable,str(ROOT/'candidate-multi/direct_bridge.py'),'--images',str(manifest),'--allow-dynamic'],env={**__import__('os').environ,'PYTHONPATH':str(ROOT)},stdout=subprocess.PIPE,text=True)
try:
 assert child.stdout.readline().strip()=='http://127.0.0.1:47653/'
 with urllib.request.urlopen('http://127.0.0.1:47653/') as r:token=re.search(r'<pre>([A-Za-z0-9_-]{43})</pre>',r.read().decode()).group(1)
 html="""<!doctype html><input id=code type=password><button id=connect>Connect</button><input id=trusted type=checkbox><input id=file type=file disabled><pre id=out></pre><script type=module>import {connectMulti,runDirectMulti} from '/official-direct-local.mjs';let token;const q=id=>document.getElementById(id);q('connect').onclick=async()=>{try{token=q('code').value;const c=await connectMulti(token,AbortSignal.timeout(20000));q('file').disabled=false;q('out').textContent='connected'}catch(e){q('out').textContent='not executed: '+e.message}};q('file').onchange=async()=>{q('out').textContent='running';try{const r=await runDirectMulti(q('file').files[0],token,{dynamic:q('trusted').checked,signal:AbortSignal.timeout(720000)});q('out').textContent=JSON.stringify(r)}catch(e){q('out').textContent='not executed: '+e.message}};</script>"""
 with sync_playwright() as pw:
  browser=pw.chromium.launch(headless=True,args=['--no-sandbox']);context=browser.new_context();page=context.new_page()
  try:context.grant_permissions(['local-network-access'],origin='https://vulnclear.com')
  except Exception:pass
  def route(r):
   path=r.request.url.split('https://vulnclear.com/',1)[1]
   if path=='direct-qa':r.fulfill(status=200,content_type='text/html',body=html)
   elif path=='official-direct-local.mjs':r.fulfill(status=200,content_type='text/javascript',body=(ROOT/'candidate-multi'/path).read_text())
   elif path in {'official-engine-import.mjs','official-engine-union.mjs','official-native-receipts.mjs','stream-sha256.mjs'}:r.fulfill(status=200,content_type='text/javascript',body=(ROOT/'direct-client'/path).read_text())
   else:r.abort()
  page.route('https://vulnclear.com/**',route);page.goto('https://vulnclear.com/direct-qa');page.locator('#code').fill(token);page.locator('#connect').click();page.wait_for_function("document.querySelector('#out').textContent !== ''",timeout=30000);assert page.locator('#out').inner_text()=='connected',page.locator('#out').inner_text();matched=set()
  for name,data,dynamic,expected in cases:
   if dynamic:page.locator('#trusted').check()
   else:page.locator('#trusted').uncheck()
   page.locator('#file').set_input_files({'name':name,'mimeType':'application/octet-stream','buffer':data});page.wait_for_function("!['connected','running'].includes(document.querySelector('#out').textContent)",timeout=730000);out=json.loads(page.locator('#out').inner_text());assert out['digest']==runner.sha(data);actual={r['engine'] for r in out['receipts']};assert actual==expected,(actual,expected);matched|=actual;print('VC_DIRECT_MULTI '+json.dumps({'name':name,'engines':sorted(actual),'observations':len(out['output']['officialEvidence']),'explicitTrustedDynamic':dynamic}),flush=True)
  assert matched==set(runner.ALL)-{'blint'};print('VC_DIRECT_MULTI_SUMMARY '+json.dumps({'officialEngines':sorted(matched),'count':len(matched),'scope':'representative public fixtures, test origin; no VSB-10 or public-site claim'}));browser.close()
finally:child.terminate();child.wait(timeout=10)
