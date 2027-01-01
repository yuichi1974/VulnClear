import gzip,json,pathlib,re,subprocess,sys,tempfile,urllib.request,os
from playwright.sync_api import sync_playwright
ROOT=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'candidate-multi'))
import runner,sca_extension as sca
with tempfile.TemporaryDirectory() as d:
 p=pathlib.Path(d)
 ref=sca.prepare(p/'unused.json')
 # SCA-only validation: reuse the existing immutable image validation and
 # status endpoint; the BLint path is not called. No existing engine re-run.
 subprocess.run(['docker','build','--tag','vc-sca-status-blint','-f',str(ROOT/'native/Dockerfile.blint'),str(ROOT/'native')],check=True)
 blint=subprocess.check_output(['docker','image','inspect','--format','{{.Id}}','vc-sca-status-blint'],text=True).strip()
 subprocess.run(['docker','pull','alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc'],check=True)
 archive=p/'alpine.docker.tar';subprocess.run(['docker','save','-o',str(archive),'alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc'],check=True)
 data=gzip.compress(archive.read_bytes());assert len(data)<=runner.MAX
 manifest=p/'images.json';manifest.write_text(json.dumps({'blint':blint,'sca':ref}))
 child=subprocess.Popen([sys.executable,str(ROOT/'candidate-multi/sca_extension.py'),'--images',str(manifest)],env={**os.environ,'PYTHONPATH':str(ROOT)},stdout=subprocess.PIPE,text=True)
 try:
  assert child.stdout.readline().strip()=='http://127.0.0.1:47653/'
  with urllib.request.urlopen('http://127.0.0.1:47653/') as r:token=re.search(r'<pre>([A-Za-z0-9_-]{43})</pre>',r.read().decode()).group(1)
  html="""<!doctype html><input id=code type=password><button id=connect>Connect</button><input id=file type=file disabled><pre id=out></pre><script type=module>import {connectMulti,runDirectMulti} from '/official-direct-local.mjs';let token;const q=id=>document.getElementById(id);q('connect').onclick=async()=>{try{token=q('code').value;await connectMulti(token,AbortSignal.timeout(20000));q('file').disabled=false;q('out').textContent='connected'}catch(e){q('out').textContent='not executed: '+e.message}};q('file').onchange=async()=>{q('out').textContent='running';try{const r=await runDirectMulti(q('file').files[0],token,{signal:AbortSignal.timeout(720000)});q('out').textContent=JSON.stringify(r)}catch(e){q('out').textContent='not executed: '+e.message}};</script>"""
  with sync_playwright() as pw:
   browser=pw.chromium.launch(headless=True,args=['--no-sandbox']);context=browser.new_context();page=context.new_page()
   try:context.grant_permissions(['local-network-access'],origin='https://vulnclear.com')
   except Exception:pass
   def route(r):
    path=r.request.url.split('https://vulnclear.com/',1)[1]
    if path=='sca-qa':r.fulfill(status=200,content_type='text/html',body=html)
    elif path in {'official-direct-local.mjs','official-engine-import.mjs','official-engine-union.mjs','official-native-receipts.mjs','stream-sha256.mjs'}:r.fulfill(status=200,content_type='text/javascript',body=(ROOT/'sca-client'/path).read_text())
    else:r.abort()
   page.route('https://vulnclear.com/**',route);page.goto('https://vulnclear.com/sca-qa')
   page.locator('#code').fill(token);page.locator('#connect').click();page.wait_for_function("document.querySelector('#out').textContent !== ''",timeout=30000);assert page.locator('#out').inner_text()=='connected'
   page.locator('#file').set_input_files({'name':'alpine.docker.tar.gz','mimeType':'application/octet-stream','buffer':data});page.wait_for_function("!['connected','running'].includes(document.querySelector('#out').textContent)",timeout=730000)
   out=json.loads(page.locator('#out').inner_text());assert out['digest']==runner.sha(data);assert {r['engine'] for r in out['receipts']}=={'syft','trivy'};assert all(r['status']=='executed' for r in out['reports'])
   candidates=[r for r in out['output']['officialEvidence'] if r['kind']=='component-candidate'];assert len(candidates)==14 and all(len(r['provenance'])==2 for r in candidates)
   print('VC_SCA_BROWSER',json.dumps({'sha256':out['digest'],'engines':['syft','trivy'],'candidates':len(candidates),'bothProvenances':sum(len(r['provenance'])==2 for r in candidates),'actualBrowser':True,'productionUI':False,'dynamic':False}))
   page.locator('#file').set_input_files({'name':'bad.docker.tar.gz','mimeType':'application/octet-stream','buffer':b'not an archive'});page.wait_for_function("document.querySelector('#out').textContent.startsWith('not executed:')",timeout=30000)
   print('VC_SCA_INVALID_REJECTED')
   browser.close()
 finally:child.terminate();child.wait(timeout=10)
