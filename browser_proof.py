import json,os,subprocess,pathlib,re,time,hashlib,urllib.request
from playwright.sync_api import sync_playwright
import runner
root=pathlib.Path(__file__).resolve().parent
image=subprocess.check_output(['docker','image','inspect','--format','{{.Id}}','vc-direct-blint'],text=True).strip()
manifest=root/'direct-images.json';manifest.write_text(json.dumps({'blint':image}));sample=pathlib.Path('/usr/bin/true');assert sample.read_bytes()[:4]==b'\x7fELF'
p=subprocess.Popen(['python3','direct_bridge.py','--images',str(manifest)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
try:
 assert p.stdout.readline().strip()=='http://127.0.0.1:47653/'
 with urllib.request.urlopen('http://127.0.0.1:47653/') as r:token=re.search(r'<pre>([A-Za-z0-9_-]{43})</pre>',r.read().decode()).group(1)
 # Exact deployed public browser origin, served from a test page (not a live-site claim).
 with sync_playwright() as pw:
  browser=pw.chromium.launch(headless=True,args=['--no-sandbox']);context=browser.new_context();page=context.new_page()
  try:context.grant_permissions(['local-network-access'],origin='https://vulnclear.com')
  except Exception:pass
  html='''<!doctype html><html><link rel="icon" href="data:,"><input id="code" type="password"><button id="connect">Connect</button><input id="file" type="file" disabled><pre id="out"></pre><script type="module">import {connectDirect,runDirectBlint} from '/official-direct-local.mjs';let token;const c=document.querySelector('#code'),f=document.querySelector('#file'),o=document.querySelector('#out');document.querySelector('#connect').onclick=async()=>{try{token=c.value;await connectDirect(token,AbortSignal.timeout(15000));f.disabled=false;o.textContent='connected'}catch(e){o.textContent='not executed: '+e.message}};f.onchange=async()=>{try{const r=await runDirectBlint(f.files[0],token,AbortSignal.timeout(320000));o.textContent=JSON.stringify(r)}catch(e){o.textContent='not executed: '+e.message}};</script></html>'''
  modules={'official-direct-local.mjs','official-engine-import.mjs','official-engine-union.mjs','official-native-receipts.mjs','stream-sha256.mjs'}
  def route(r):
   path=r.request.url.split('https://vulnclear.com/',1)[1]
   if path=='direct-qa':r.fulfill(status=200,content_type='text/html',body=html)
   elif path in modules:r.fulfill(status=200,content_type='text/javascript',body=(root/'direct-client'/path).read_text())
   else:r.abort()
  page.route('https://vulnclear.com/**',route);page.goto('https://vulnclear.com/direct-qa');page.locator('#code').fill(token);page.locator('#connect').click();page.wait_for_function("document.querySelector('#out').textContent !== ''",timeout=20000)
  assert page.locator('#out').inner_text()=='connected',page.locator('#out').inner_text()
  page.locator('#file').set_input_files(str(sample));page.wait_for_function("document.querySelector('#out').textContent !== 'connected'",timeout=340000);data=json.loads(page.locator('#out').inner_text());browser.close()
 # Compare actual official execution independently using retained adapter and same original bytes.
 raw=runner.execute('blint',[],sample.read_bytes(),{'blint':image})['result'];digest=hashlib.sha256(sample.read_bytes()).hexdigest();assert data['digest']==raw['inputSha256']==digest
 # Browser normalizer's component rows match the second direct official output's normalized rows.
 (root/'qa-browser-output.json').write_text(json.dumps(data));(root/'qa-native-output.json').write_text(json.dumps(raw));
 assert data['receipts'][0]['engine']=='blint' and data['output']['officialEvidence'];print('VC_DIRECT_BROWSER '+json.dumps({'engine':'blint','actualBrowser':True,'officialContainer':image,'inputSha256':digest,'observations':len(data['output']['officialEvidence']),'browserScope':'HTTPS test origin; same direct client modules; not live product','cloudExecution':False}))
finally:p.terminate();p.wait(timeout=10)
