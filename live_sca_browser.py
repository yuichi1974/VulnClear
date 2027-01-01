import base64,gzip,json,pathlib,re,subprocess,sys,tempfile,urllib.request,os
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
  with sync_playwright() as pw:
   browser=pw.chromium.launch(headless=True,args=['--no-sandbox'])
   for lang in ('ja','en'):
    context=browser.new_context(viewport={'width':390,'height':844},device_scale_factor=1,is_mobile=True,has_touch=True);page=context.new_page()
    try:context.grant_permissions(['local-network-access'],origin='https://vulnclear.com')
    except Exception:pass
    page.goto('https://vulnclear.com/'+('en' if lang=='en' else ''),wait_until='domcontentloaded')
    page.get_by_role('link',name='Try 100 sample components' if lang=='en' else 'サンプル100件で試す',exact=True).first.wait_for()
    size=page.evaluate('({window:innerWidth,document:document.documentElement.scrollWidth,height:innerHeight})')
    primary=page.get_by_role('link',name='Try 100 sample components' if lang=='en' else 'サンプル100件で試す',exact=True).first.bounding_box()
    print('VC_MOBILE_V301',json.dumps({'lang':lang,'size':size,'primary':primary,'count':page.locator('.vc-engine-number').inner_text()}))
    assert size['document']<=391 and primary and primary['y']<844
    shot=base64.b64encode(page.screenshot(type='jpeg',quality=55)).decode()
    for i in range(0,len(shot),4000):print('VC_MOBILE_IMAGE',lang,i//4000,shot[i:i+4000])
    page.get_by_role('link',name='Analyze with official engines' if lang=='en' else '公式エンジンで解析',exact=True).first.click()
    section=page.locator('#official-engine-direct');section.locator('input[type=password]').wait_for(timeout=90000)
    section.locator('input[type=password]').fill(token);section.get_by_role('button',name='Connect' if lang=='en' else '接続',exact=True).click()
    page.wait_for_function("!document.querySelector('#official-engine-direct input[type=file]').disabled",timeout=30000)
    section.locator('input[type=file]').set_input_files({'name':'alpine.docker.tar.gz','mimeType':'application/octet-stream','buffer':data})
    result=section.get_by_label('Official engine results' if lang=='en' else '公式エンジン解析結果');result.wait_for(timeout=730000);txt=result.inner_text()
    assert runner.sha(data) in txt
    for engine in ('syft','trivy'):assert (engine+': '+('Result received' if lang=='en' else '実行結果あり')) in txt
    assert 'busybox' in txt
    print('VC_LIVE_SCA',json.dumps({'lang':lang,'sha256':runner.sha(data),'engines':['syft','trivy'],'actualPublicUI':True,'oneHomeAction':True,'manualReportTransfer':False,'dynamic':False,'width':390}))
    context.close()
   browser.close()
 finally:child.terminate();child.wait(timeout=10)
