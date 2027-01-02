"""Opt-in loopback bridge; only a user-owned, already-prepared Docker host. No paid or remote execution."""
import argparse, hmac, json, pathlib, re, secrets, tempfile, time, base64, hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import runner
PORT=47653
ORIGIN='https://vulnclear.com'
MAX=runner.MAX_ELF
TOKEN_RE=re.compile(r'[A-Za-z0-9_-]{43}')

def serve(image,port=PORT,token=None,images=None,allow_dynamic=False,sca_versions=None):
 images=images or {"blint":image}
 enabled=tuple(e for e in runner.ALL if runner.GROUP[e] in images and (e not in runner.DYNAMIC or allow_dynamic) and (e!="dependency-track" or "dtrack-server" in images))
 sca_ready=sca_versions=={'syft':'1.58.0','trivy':'0.77.0'} and {'syft','trivy'}<=set(enabled)
 def current_sca_ready():
  if not sca_ready:return False
  try:runner.authed_image(images['sca']);return True
  except Exception:return False
 if not sca_ready:enabled=tuple(e for e in enabled if e not in ('syft','trivy'))
 token=token or secrets.token_urlsafe(32)
 assert TOKEN_RE.fullmatch(token)
 class H(BaseHTTPRequestHandler):
  def setup(self):
   super().setup();self.connection.settimeout(15)
  def log_message(self,*a):pass
  def host_ok(self):return self.headers.get_all('Host')==[f'127.0.0.1:{self.server.server_port}']
  def origin_ok(self):return self.host_ok() and self.headers.get_all('Origin')==[ORIGIN]
  def auth(self):
   v=self.headers.get_all('X-VC-Token') or []
   return self.origin_ok() and len(v)==1 and hmac.compare_digest(v[0],token)
  def reply(self,code,body=b'',typ='application/json'):
   self.send_response(code);self.send_header('Content-Type',typ);self.send_header('Content-Length',str(len(body)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Referrer-Policy','no-referrer');self.send_header('Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; style-src 'unsafe-inline'")
   if self.origin_ok():
    self.send_header('Access-Control-Allow-Origin',ORIGIN);self.send_header('Vary','Origin');self.send_header('Access-Control-Allow-Methods','POST, OPTIONS');self.send_header('Access-Control-Allow-Headers','X-VC-Token, Content-Type, X-VC-Name, X-VC-Dynamic');self.send_header('Access-Control-Allow-Private-Network','true')
   self.end_headers();self.wfile.write(body)
  def do_GET(self):
   if not self.host_ok() or self.path!='/' or self.headers.get('Origin') is not None:
    self.reply(403);return
   # Token visible only to local user in top-level loopback UI; no open redirects, external assets or logging.
   page=f'<!doctype html><html lang="ja"><meta charset="utf-8"><title>VulnClear Local Connector</title><h1>VulnClear Local Connector</h1><p>Pairing code / 接続コード: copy into the official VulnClear analysis screen. Do not share.</p><pre>{token}</pre><p>BLint 4.2.4; local Docker only. Dynamic execution disabled.</p><a href="https://vulnclear.com/products#official-engine-direct" rel="noreferrer">VulnClear</a></html>'
   self.reply(200,page.encode(),'text/html; charset=utf-8')
  def do_OPTIONS(self):
   headers=set(x.strip().lower() for x in self.headers.get('Access-Control-Request-Headers','').split(',') if x.strip())
   if not self.origin_ok() or self.path not in ('/status','/blint','/analyze') or self.headers.get('Access-Control-Request-Method')!='POST' or not headers<= {'x-vc-token','content-type','x-vc-name','x-vc-dynamic'} or 'x-vc-token' not in headers:self.reply(403);return
   self.reply(204)
  def do_POST(self):
   if not self.auth() or self.path not in ('/status','/blint','/analyze'):self.reply(403);return
   try:
    lengths=self.headers.get_all('Content-Length') or []
    if len(lengths)!=1 or not re.fullmatch(r'[0-9]{1,10}',lengths[0]) or self.headers.get('Transfer-Encoding') is not None:raise ValueError('framing')
    n=int(lengths[0])
    if self.path=='/status':
     if n!=0:raise ValueError('status body')
     runner.authed_image(image)
     ready=current_sca_ready()
     visible=enabled if ready else tuple(e for e in enabled if e not in ('syft','trivy'))
     data=json.dumps({'protocol':'vulnclear-direct-local/1','engines':list(visible),'dynamicAllowed':allow_dynamic,'cloudExecution':False,**({'scaVersions':sca_versions} if ready else {})}).encode();self.reply(200,data);return
    if self.path=='/analyze':
     names=self.headers.get_all('X-VC-Name') or []; dyn=self.headers.get_all('X-VC-Dynamic') or []
     if len(names)!=1 or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',names[0]) or names[0] in ('.','..') or dyn not in (['yes'],['no']) or (dyn==['yes'] and not allow_dynamic) or not 1<=n<=runner.MAX or self.headers.get_all('Content-Type')!=['application/octet-stream']:raise ValueError('format or consent')
     if names[0].lower().endswith(('.docker.tar','.docker.tar.gz')) and not current_sca_ready():raise ValueError('SCA update required')
     deadline=time.monotonic()+120;b=bytearray();left=n
     while left:
      remaining=deadline-time.monotonic()
      if remaining<=0:raise ValueError('deadline')
      self.connection.settimeout(min(15,remaining));part=self.rfile.read1(min(1024*1024,left))
      if not part:raise ValueError('truncated')
      b.extend(part);left-=len(part)
     data=bytes(b);selected=runner.plan(names[0],data,dyn==['yes']);selected_names={e for e,_ in selected}
     if not selected_names<=set(enabled):raise ValueError('engine not enabled')
     # No generic archives, automatic provisioning, remote Docker or default execution.
     result=runner.analyze(names[0],data,dyn==['yes'],images)
     bundle=result['bundleForV290'];artifacts=result['additionalOriginalsBase64'];reports=[{'engine':r['engine'],'status':r['status']} for r in result['reports']]
     if not bundle or result['normalizationUnsupported'] or {e['engine'] for e in bundle['entries']}!={r['engine'] for r in reports if r['status']=='executed'}:raise ValueError('incomplete bound evidence')
     if any(len(v)>12*1024*1024 for v in artifacts.values()) or len(artifacts)>8:raise ValueError('generated artifact limit')
     response={'protocol':'vulnclear-direct-local/2','cloudExecution':False,'bundle':bundle,'inputSha256':result['sourceSha256'],'reports':reports,'notRun':result['notRun'],'generatedOriginals':artifacts}
     encoded=json.dumps(response,separators=(',',':')).encode()
     if len(encoded)>24*1024*1024:raise ValueError('response limit')
     self.reply(200,encoded);return
    if not 64<=n<=MAX or self.headers.get_all('Content-Type')!=['application/octet-stream']:raise ValueError('size/type')
    # No filename supplied by browser, no host path or archive handling, no dynamic run.
    deadline=time.monotonic()+120
    with tempfile.TemporaryFile() as f:
     left=n
     while left:
      remaining=deadline-time.monotonic()
      if remaining<=0:raise ValueError('deadline')
      self.connection.settimeout(min(15,remaining));b=self.rfile.read1(min(1024*1024,left))
      if not b:raise ValueError('truncated')
      f.write(b);left-=len(b)
     result=runner.analyze_elf_stream(f,n,'input.bin',{'blint':image})
    # Return only bounded evidence, never duplicate large raw report.
    self.reply(200,json.dumps({'protocol':'vulnclear-direct-local/1','bundle':result['bundleForV290'],'cloudExecution':False,'engine':'blint','inputSha256':result['sourceSha256']},separators=(',',':')).encode())
   except Exception:self.reply(400,b'{"error":"Official engine not executed or result not validated"}')
 server=HTTPServer(('127.0.0.1',port),H);print(f'http://127.0.0.1:{server.server_port}/',flush=True);server.serve_forever()
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--images',type=pathlib.Path,required=True);p.add_argument('--allow-dynamic',action='store_true');a=p.parse_args();images=json.loads(a.images.read_text());image=images['blint'];[runner.authed_image(i) for i in images.values()];serve(image,images=images,allow_dynamic=a.allow_dynamic)

