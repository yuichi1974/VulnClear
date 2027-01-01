import json, pathlib, re, subprocess, urllib.request
from playwright.sync_api import sync_playwright
root=pathlib.Path(__file__).resolve().parent
image=subprocess.check_output(['docker','image','inspect','--format','{{.Id}}','vc-direct-blint'],text=True).strip()
manifest=root/'direct-images.json';manifest.write_text(json.dumps({'blint':image}));sample=pathlib.Path('/usr/bin/true')
p=subprocess.Popen(['python3','direct_bridge.py','--images',str(manifest)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
try:
 assert p.stdout.readline().strip()=='http://127.0.0.1:47653/'
 with urllib.request.urlopen('http://127.0.0.1:47653/') as r:token=re.search(r'<pre>([A-Za-z0-9_-]{43})</pre>',r.read().decode()).group(1)
 with sync_playwright() as pw:
  browser=pw.chromium.launch(headless=True,args=['--no-sandbox'])
  for lang in ['ja','en']:
   context=browser.new_context();page=context.new_page()
   try:context.grant_permissions(['local-network-access'],origin='https://vulnclear.com')
   except Exception:pass
   page.goto('https://vulnclear.com/products?lang='+lang,wait_until='domcontentloaded');parent=page.get_by_text('Compare product builds | OSS, static analysis and runtime records' if lang=='en' else '製品ビルドの変更を比較｜OSS・静的解析・実行記録',exact=True);parent.wait_for(timeout=60000);parent.click()
   section=page.locator('#official-engine-direct');section.wait_for(timeout=30000)
   code=section.locator('input[type=password]');code.fill(token);section.get_by_role('button',name='Connect' if lang=='en' else '接続',exact=True).click();file=section.locator('input[type=file]');page.wait_for_function("!document.querySelector('#official-engine-direct input[type=file]').disabled",timeout=30000);file.set_input_files(str(sample));result=section.get_by_label('Official BLint results' if lang=='en' else '公式BLint解析結果');result.wait_for(timeout=350000);txt=result.inner_text();assert 'SHA-256:' in txt and len(result.locator('li').all())>0;print('VC_LIVE_DIRECT '+json.dumps({'lang':lang,'url':page.url,'engine':'blint','observations':len(result.locator('li').all()),'hash':re.search(r'SHA-256: ([a-f0-9]{64})',txt).group(1),'directLive':True,'manualReportTransfer':False}));context.close()
  browser.close()
finally:p.terminate();p.wait(timeout=10)
