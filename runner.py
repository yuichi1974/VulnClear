"""Local-only execution candidate. No cloud APIs, pull, build, remote Docker, shell expansion or public listener."""
import argparse,base64,hashlib,json,os,pathlib,re,resource,secrets,subprocess,tempfile
from http.server import BaseHTTPRequestHandler,HTTPServer
MAX=8*1024*1024
OUT=16*1024*1024
DYNAMIC={'asan','ubsan','llvm-cov'}
GROUP={'blint':'blint','nuget':'dotnet','roslyn':'dotnet','clang':'llvm','clang-static-analyzer':'llvm','asan':'llvm','ubsan':'llvm','llvm-cov':'llvm','omnibor':'llvm','zap':'zap','dependency-track':'dtrack-client'}
ALL=tuple(GROUP)
SERVER='dependencytrack/apiserver@sha256:13ef5f62b41e3c6a2a3bf401b7bb8d34da15b28c29cde425a2ccbf13643e026c'
DOCKER=['docker','--host','unix:///var/run/docker.sock']
def sha(b):return hashlib.sha256(b).hexdigest()
def plan(name,data,dynamic=False):
 if not data or len(data)>MAX:raise ValueError('file limit')
 n=name.lower()
 if n.endswith('.c'):return [('clang',[]),('clang-static-analyzer',[]),('omnibor',[])]+([(e,[]) for e in ('asan','ubsan','llvm-cov')] if dynamic else [])
 if n.endswith('.csrc.zip') and data.startswith(b'PK\x03\x04'):return [('clang',[]),('clang-static-analyzer',[]),('omnibor',[])]+([(e,[]) for e in ('asan','ubsan','llvm-cov')] if dynamic else [])
 if n.endswith('.cs'):return [('roslyn',['csharp'])]
 if n.endswith('.nupkg'):return [('nuget',['package'])]
 if data[:4]==b'\x7fELF':return [('blint',[])]
 if n.endswith(('.har','.json')):
  x=json.loads(data)
  if n.endswith('.har') and isinstance(x.get('log',{}).get('entries'),list):return [('zap',[])]
  if n.endswith('project.assets.json') and isinstance(x.get('targets'),dict):return [('nuget',['assets'])]
  if x.get('bomFormat')=='CycloneDX' and isinstance(x.get('components'),list):return [('dependency-track',[])]
 raise ValueError('unsupported format')
def limits():resource.setrlimit(resource.RLIMIT_FSIZE,(OUT,OUT));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
def cli(args,data=b'',timeout=20):
 with tempfile.TemporaryFile() as o,tempfile.TemporaryFile() as e:
  p=subprocess.run(DOCKER+args,input=data,stdout=o,stderr=e,timeout=timeout,preexec_fn=limits,env={'PATH':os.environ.get('PATH','/usr/bin:/bin'),'HOME':os.environ.get('HOME','/tmp'),'LANG':'C.UTF-8'})
  o.seek(0);b=o.read(OUT+1)
  if len(b)>OUT or p.returncode:raise RuntimeError('Docker/tool failed or output truncated')
  return b
def authed_image(ref):
 if not re.fullmatch(r'sha256:[a-f0-9]{64}',ref):raise ValueError('local immutable image ID required')
 if cli(['image','inspect','--format','{{.Id}}',ref]).decode().strip()!=ref:raise RuntimeError('image mismatch')
 return ref
def container_flags(name,network='none',mem='2g',pids='192'):
 return ['run','--rm','--pull=never','--name',name,'--network',network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--memory',mem,'--memory-swap',mem,'--cpus','2','--pids-limit',pids,'--log-driver','none','--tmpfs','/tmp:rw,nosuid,nodev,exec,size=512m,mode=1777']
def cleanup(name):
 try:cli(['rm','-f',name],timeout=15)
 except Exception:pass
def execute(engine,args,data,images):
 group=GROUP[engine]
 ref=authed_image(images[group]);name='vulnclear-local-'+secrets.token_hex(12)
 try:
  if engine=='dependency-track':
   # Official server in its own network-none namespace. Sidecar shares only that namespace.
   s=name+'-server'
   authed_image(images['dtrack-server'])
   if SERVER not in json.loads(cli(['image','inspect','--format','{{json .RepoDigests}}',images['dtrack-server']])):raise RuntimeError('Dependency-Track registry digest mismatch')
   try:
    flags=container_flags(s,mem='6g',pids='512')
    cli(flags+['--tmpfs','/data:rw,nosuid,nodev,size=1024m,mode=1777','-e','JAVA_TOOL_OPTIONS=-Xmx3g','-d',images['dtrack-server']])
    b=cli(container_flags(name,network='container:'+s,mem='256m',pids='64')+['-i',ref],data,timeout=510)
   finally:cleanup(s)
  else:
   flags=container_flags(name)
   if engine in ('clang','clang-static-analyzer','asan','ubsan','llvm-cov','omnibor'):
    script='/proof/omni_entry.py' if engine=='omnibor' else '/proof/llvm_entry.py'
    b=cli(flags+['--entrypoint','python3','-i',ref,script,engine],data,timeout=240)
   else:b=cli(flags+['-i',ref,*args],data,timeout=240)
  result=json.loads(b);return {'engine':engine,'status':'executed','runtimeDigest':ref.split(':')[1],'inputSha256':sha(data),'result':result,'rawOutputSha256':sha(b)}
 finally:cleanup(name)
def bundle_for(reports,data):
 entries=[];extra={};unsupported=[]
 for r in reports:
  if r["status"]!="executed":continue
  e=r["engine"];v=r["result"];raw=v.get("raw",v);primary=sha(data)
  if e=="omnibor":
   blob=base64.b64decode(v["artifacts"]["input.a"],validate=True);primary=sha(blob)
   if raw.get("archiveSha256")!=primary or v.get("sourceSha256")!=sha(data):raise ValueError("archive binding")
   extra["input.a"]=v["artifacts"]["input.a"]
  if e=="dependency-track":
   rows=v["records"];declared_rows=json.loads(data)["components"]
   def identity(c):
    return (c.get("name"),c.get("version"),c.get("purl"),c.get("sha256"))
   def declared_identity(c):
    hashes=[h.get("content") for h in c.get("hashes",[]) if h.get("alg")=="SHA-256"]
    return (c.get("name"),c.get("version"),c.get("purl"),hashes[0] if len(hashes)==1 else None)
   n=len(declared_rows)
   actual=[identity(c) for c in rows];expected=[declared_identity(c) for c in declared_rows]
   if not 1<=n<=1000 or len(rows)!=n or v["declaredComponentCount"]!=n or v["readbackComponentCount"]!=n or any(not all(isinstance(x,str) and x for x in y) or not re.fullmatch(r"[a-f0-9]{64}",y[3]) for y in actual+expected) or len(set(actual))!=n or sorted(actual)!=sorted(expected):
    unsupported.append(e);continue
   raw={"version":v["version"],"records":[{"name":name,"version":ver,"purl":purl,"sha256":digest,"bomSha256":v["bomSha256"],"componentCount":n} for name,ver,purl,digest in actual]}
  declared=raw.get("archiveSha256") if e=="omnibor" else raw.get("inputSha256") if e!="dependency-track" else raw["records"][0]["bomSha256"]
  if declared!=primary:raise ValueError("raw input binding")
  config=json.dumps({"engine":e,"configuration":raw.get("configuration",v.get("configuration","local-default-profile")),"settings":raw.get("settings",{})},sort_keys=True,separators=(",",":"))
  entries.append({"engine":e,"inputSha256":primary,"configurationSha256":sha(config.encode()),"runtimeDigest":r["runtimeDigest"],"raw":json.dumps(raw,separators=(",",":"))})
 bundle={"schema":"vulnclear-official-engine-report-bundle/1","entries":entries}
 if len(json.dumps(bundle).encode())>8*1024*1024:
  return None,{},[r["engine"] for r in reports if r["status"]=="executed"]
 return bundle,extra,unsupported
def analyze(name,data,dynamic,images):
 selected=plan(name,data,dynamic);reports=[]
 for engine,args in selected:
  try:reports.append(execute(engine,args,data,images))
  except Exception:reports.append({'engine':engine,'status':'failed_or_unavailable','inputSha256':sha(data)})
 bundle,artifacts,unmapped=bundle_for(reports,data)
 return {'bundleForV290':bundle,'additionalOriginalsBase64':artifacts,'normalizationUnsupported':unmapped,'schema':'vulnclear-local-native-run/1','sourceName':name,'sourceSha256':sha(data),'reports':reports,'notRun':[e for e in ALL if e not in dict(selected)],'cloudExecution':False,'wholeProductParity':False}
def serve(images):
 token=secrets.token_urlsafe(32)
 page=pathlib.Path(__file__).with_name('index.html').read_text().replace('__TOKEN__',token)
 class H(BaseHTTPRequestHandler):
  def log_message(self,*a):pass
  def send(self,status,body,ct):
   self.send_response(status);self.send_header('Content-Type',ct);self.send_header('Content-Length',str(len(body)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'");self.end_headers();self.wfile.write(body)
  def valid(self):return self.headers.get('Host')==f'127.0.0.1:{self.server.server_port}'
  def do_GET(self):
   if self.path!='/' or not self.valid():self.send(403,b'Forbidden','text/plain');return
   self.send(200,page.encode(),'text/html; charset=utf-8')
  def do_POST(self):
   origin=f'http://127.0.0.1:{self.server.server_port}'
   if not self.valid() or self.headers.get('Origin')!=origin or self.headers.get('X-VC-Token')!=token or self.path!='/analyze':self.send(403,b'Forbidden','text/plain');return
   try:
    self.connection.settimeout(15)
    size=int(self.headers.get('Content-Length','0'));name=self.headers.get('X-VC-Name','')
    if not 1<=size<=MAX or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',name) or name in ('.','..'):raise ValueError()
    b=self.rfile.read(size)
    if len(b)!=size:raise ValueError()
    r=analyze(name,b,self.headers.get('X-VC-Dynamic')=='yes',images);self.send(200,json.dumps(r).encode(),'application/json')
   except Exception:self.send(400,b'{"error":"Unsupported or incomplete input"}','application/json')
 server=HTTPServer(('127.0.0.1',0),H);print(f'http://127.0.0.1:{server.server_port}/',flush=True);server.serve_forever()
if __name__=='__main__':
 ap=argparse.ArgumentParser();ap.add_argument('--images',type=pathlib.Path,required=True);a=ap.parse_args();images=json.loads(a.images.read_text())
 if set(images)!=set(GROUP.values())|{'dtrack-server'}:raise SystemExit('Explicit image IDs required for the six local runtime groups')
 if any(not re.fullmatch(r'sha256:[a-f0-9]{64}',v) for v in images.values()):raise SystemExit('Immutable local image IDs only')
 serve(images)
