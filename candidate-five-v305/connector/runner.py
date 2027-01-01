"""Local-only execution candidate. No cloud APIs, pull, build, remote Docker, shell expansion or public listener."""
import math,time,sys,argparse,base64,hashlib,json,os,pathlib,re,resource,secrets,subprocess,tempfile,io,zipfile,stat
from http.server import BaseHTTPRequestHandler,HTTPServer
import project_preflight
import batch_input
MAX=8*1024*1024
MAX_ELF=320*1024*1024
OUT=16*1024*1024
DYNAMIC={'asan','ubsan','llvm-cov'}
GROUP={'blint':'blint','nuget':'dotnet','roslyn':'dotnet','clang':'llvm','clang-static-analyzer':'llvm','asan':'llvm','ubsan':'llvm','llvm-cov':'llvm','omnibor':'llvm','zap':'zap','dependency-track':'dtrack-client'}
ALL=tuple(GROUP)
SERVER='dependencytrack/apiserver@sha256:13ef5f62b41e3c6a2a3bf401b7bb8d34da15b28c29cde425a2ccbf13643e026c'
DOCKER=['docker','--host','unix:///var/run/docker.sock']
def sha(b):return hashlib.sha256(b).hexdigest()
def safe_text(data):
 if b"\x00" in data:raise ValueError("NUL in text")
 data.decode("utf-8-sig",errors="strict")
def strict_json(data):
 safe_text(data)
 def pairs(items):
  result={}
  for key,value in items:
   if key in result:raise ValueError("duplicate JSON key")
   result[key]=value
  return result
 def bad(value):raise ValueError("nonfinite JSON number")
 def finite(value):
  x=float(value)
  if not math.isfinite(x):raise ValueError("nonfinite JSON number")
  return x
 x=json.loads(data,object_pairs_hook=pairs,parse_constant=bad,parse_float=finite)
 stack=[(x,0)];count=0
 while stack:
  v,d=stack.pop();count+=1
  if d>64 or count>250000:raise ValueError("JSON complexity limit")
  if isinstance(v,dict):stack.extend((z,d+1) for z in v.values())
  elif isinstance(v,list):stack.extend((z,d+1) for z in v)
 return x
def validate_zip(data,source=False):
 with zipfile.ZipFile(io.BytesIO(data)) as z:
  members=z.infolist();limit=8*1024*1024 if source else 64*1024*1024
  if not 1<=len(members)<=(32 if source else 4096):raise ValueError("ZIP member limit")
  total=0;names=set();c=0
  for i in members:
   name=i.filename
   if len(name)>512 or "\\" in name or name.startswith("/") or ":" in name or any(p in ("","..",".") for p in name.rstrip("/").split("/")) or any(ord(ch)<32 for ch in name):raise ValueError("ZIP path")
   if name.casefold().rstrip("/") in names:raise ValueError("duplicate ZIP name")
   names.add(name.casefold().rstrip("/"))
   if i.flag_bits&1 or i.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):raise ValueError("ZIP encoding")
   mode=stat.S_IFMT(i.external_attr>>16)
   if mode not in (0,stat.S_IFREG,stat.S_IFDIR) or (i.is_dir() and not name.endswith("/")):raise ValueError("ZIP entry type")
   total+=i.file_size
   if total>limit or i.file_size>limit or (i.file_size>1024*1024 and i.file_size>200*max(1,i.compress_size)):raise ValueError("ZIP expanded limit")
   if source:
    if i.is_dir() or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,100}",name):raise ValueError("flat source package required")
    if name.endswith((".c",".h")):safe_text(z.read(i));c+=name.endswith(".c")
    elif name not in ("LICENSE","LICENSE.txt","README.md"):raise ValueError("unsupported source package entry")
  if source and not 1<=c<=8:raise ValueError("C translation unit limit")
  if not source and not any(n.endswith(".nuspec") for n in names):raise ValueError("NuGet manifest missing")
def plan(name,data,dynamic=False):
 if not data or len(data)>MAX:raise ValueError('file limit')
 if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",name) or name in (".",".."):raise ValueError("file name")
 n=name.lower()
 if n.endswith('.c'):
  safe_text(data);return [('clang',[]),('clang-static-analyzer',[]),('omnibor',[])]+([(e,[]) for e in ('asan','ubsan','llvm-cov')] if dynamic else [])
 if n.endswith('.csrc.zip'):
  validate_zip(data,True);return [('clang',[]),('clang-static-analyzer',[]),('omnibor',[])]+([(e,[]) for e in ('asan','ubsan','llvm-cov')] if dynamic else [])
 if n.endswith('.cs'):safe_text(data);return [('roslyn',['csharp'])]
 if n.endswith('.nupkg'):validate_zip(data);return [('nuget',['package'])]
 if data[:4]==b'\x7fELF':
  if len(data)<64 or data[4] not in (1,2) or data[5] not in (1,2) or data[6]!=1:raise ValueError("unsupported ELF header")
  return [('blint',[])]
 if n.endswith(('.har','.json')):
  x=strict_json(data)
  if not isinstance(x,dict):raise ValueError("JSON object required")
  if n.endswith('.har') and isinstance(x.get('log'),dict) and isinstance(x['log'].get('entries'),list) and 1<=len(x['log']['entries'])<=1000:return [('zap',[])]
  if n.endswith('project.assets.json') and isinstance(x.get('targets'),dict) and x['targets']:return [('nuget',['assets'])]
  if x.get('bomFormat')=='CycloneDX' and isinstance(x.get('components'),list) and 1<=len(x['components'])<=1000:return [('dependency-track',[])]
 raise ValueError('unsupported or empty format')

def limits():resource.setrlimit(resource.RLIMIT_FSIZE,(OUT,OUT));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
def cli(args,data=b'',timeout=20,source=None):
 with tempfile.TemporaryFile() as o,tempfile.TemporaryFile() as e:
  p=subprocess.run(DOCKER+args,**({'stdin':source} if source is not None else {'input':data}),stdout=o,stderr=e,timeout=timeout,preexec_fn=limits,env={'PATH':os.environ.get('PATH','/usr/bin:/bin'),'HOME':os.environ.get('HOME','/tmp'),'LANG':'C.UTF-8'})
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
def analyze_elf_stream(file,size,name,images):
 if not 64<=size<=MAX_ELF:raise ValueError('ELF limit')
 file.flush();file.seek(0);head=file.read(64)
 if len(head)!=64 or head[:4]!=b'\x7fELF' or head[4] not in (1,2) or head[5] not in (1,2) or head[6]!=1:raise ValueError('ELF header')
 file.seek(0);h=hashlib.sha256();n=0
 while b:=file.read(1024*1024):
  n+=len(b)
  if n>size:raise ValueError('ELF length')
  h.update(b)
 if n!=size:raise ValueError('ELF length')
 digest=h.hexdigest();file.seek(0);ref=authed_image(images['blint']);name_id='vulnclear-local-'+secrets.token_hex(12)
 try:
  output=cli(container_flags(name_id)+['-i',ref],timeout=300,source=file)
  raw=json.loads(output)
  if raw.get('inputSha256')!=digest:raise ValueError('ELF source binding')
 finally:cleanup(name_id)
 config=json.dumps({'engine':'blint','configuration':raw.get('configuration','local-default-profile'),'settings':raw.get('settings',{})},sort_keys=True,separators=(',',':'))
 entry={'engine':'blint','inputSha256':digest,'configurationSha256':sha(config.encode()),'runtimeDigest':ref.split(':')[1],'raw':json.dumps(raw,separators=(',',':'))}
 bundle={'schema':'vulnclear-official-engine-report-bundle/1','entries':[entry]}
 if len(json.dumps(bundle).encode())>8*1024*1024:raise ValueError('receipt size')
 return {'bundleForV290':bundle,'additionalOriginalsBase64':{},'normalizationUnsupported':[],'schema':'vulnclear-local-native-run/1','sourceName':name,'sourceSha256':digest,'reports':[{'engine':'blint','status':'executed','runtimeDigest':ref.split(':')[1],'inputSha256':digest,'result':raw,'rawOutputSha256':sha(output)}],'notRun':[e for e in ALL if e!='blint'],'cloudExecution':False,'wholeProductParity':False}
def isolated_preflight(file,size,name):
 file.flush();file.seek(0)
 cmd=[sys.executable,'-I',str(pathlib.Path(__file__).with_name('preflight_worker.py')),str(file.fileno()),str(size),name]
 with tempfile.TemporaryFile() as output:
  proc=subprocess.run(cmd,pass_fds=(file.fileno(),),stdout=output,stderr=subprocess.DEVNULL,timeout=150,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
  output.seek(0);raw=output.read(65537)
  if proc.returncode or len(raw)>65536:raise ValueError('preflight resource or format limit')
  result=json.loads(raw)
  if result.get('nativeExecution') is not False or result.get('wholeProductParity') is not False:raise ValueError('invalid worker result')
  return result
def serve(images,allow_dynamic=False):
 token=secrets.token_urlsafe(32)
 page=pathlib.Path(__file__).with_name('index.html').read_text().replace('__TOKEN__',token).replace('__DYNAMIC_DISABLED__','' if allow_dynamic else 'disabled').replace('__DYNAMIC_STATUS__','起動時に明示許可済み。信頼するコードのみ。' if allow_dynamic else '動的実行は初期状態で無効。使用する場合は専用のローカル起動許可が必要。')
 class H(BaseHTTPRequestHandler):
  def setup(self):
   self.request.settimeout(15);super().setup()
  def log_message(self,*a):pass
  def send(self,status,body,ct):
   self.send_response(status);self.send_header('Content-Type',ct);self.send_header('Content-Length',str(len(body)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'");self.end_headers();self.wfile.write(body)
  def valid(self):return self.headers.get_all('Host')==[f'127.0.0.1:{self.server.server_port}']
  def do_GET(self):
   if self.path!='/' or not self.valid():self.send(403,b'Forbidden','text/plain');return
   self.send(200,page.encode(),'text/html; charset=utf-8')
  def do_POST(self):
   origin=f'http://127.0.0.1:{self.server.server_port}'
   if not self.valid() or self.headers.get_all('Origin')!=[origin] or self.headers.get_all('X-VC-Token')!=[token] or self.path not in ('/analyze','/project-preflight','/analyze-elf','/analyze-batch'):self.send(403,b'Forbidden','text/plain');return
   try:
    self.connection.settimeout(15)
    length=self.headers.get_all('Content-Length') or []
    names=self.headers.get_all('X-VC-Name') or []
    if len(length)!=1 or not re.fullmatch(r'[1-9][0-9]{0,9}',length[0]) or len(names)!=1:raise ValueError('ambiguous framing')
    size=int(length[0]);name=names[0]
    dynamic=self.headers.get_all('X-VC-Dynamic') or []
    if len(dynamic)>1 or (dynamic and dynamic[0] not in ('yes','no')):raise ValueError('ambiguous execution consent')
    if dynamic==['yes'] and not allow_dynamic:raise ValueError('dynamic execution disabled by local runtime policy')
    deadline=time.monotonic()+120
    def chunks(n):
     left=n
     while left:
      remaining=deadline-time.monotonic()
      if remaining<=0:raise ValueError('upload total time limit')
      self.connection.settimeout(min(15,remaining))
      chunk=self.rfile.read1(min(left,1024*1024))
      if not chunk:raise ValueError('truncated input')
      left-=len(chunk);yield chunk
    if self.headers.get('Transfer-Encoding') is not None or len(self.headers.get_all('Content-Length') or [])!=1:raise ValueError("ambiguous framing")
    if self.path=='/analyze-batch':
     if not 1<=size<=batch_input.MAX_ARCHIVE or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',name) or not name.lower().endswith('.vc-input.zip'):raise ValueError('batch intake limit')
     b=b''.join(chunks(size))
     result=batch_input.run(b,dynamic==['yes'],images,plan,analyze,ALL)
     self.send(200,batch_input.encoded(result),'application/json');return
    if self.path=='/analyze-elf':
     if not 64<=size<=MAX_ELF or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',name) or name in ('.','..') or dynamic==['yes']:raise ValueError('ELF intake limit')
     with tempfile.TemporaryFile() as f:
      for chunk in chunks(size):f.write(chunk)
      result=analyze_elf_stream(f,size,name,images)
     self.send(200,json.dumps(result).encode(),'application/json');return
    if self.path=='/project-preflight':
     if not 1<=size<=project_preflight.MAX_COMPRESSED or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',name) or name in ('.','..'):raise ValueError("project intake limit")
     with tempfile.TemporaryFile() as f:
      for chunk in chunks(size):f.write(chunk)
      result=isolated_preflight(f,size,name)
     self.send(200,json.dumps(result).encode(),'application/json');return
    if not 1<=size<=MAX or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',name) or name in ('.','..'):raise ValueError()
    b=b''.join(chunks(size))
    if len(b)!=size:raise ValueError()
    r=analyze(name,b,dynamic==['yes'],images);self.send(200,json.dumps(r).encode(),'application/json')
   except Exception:self.send(400,b'{"error":"Unsupported or incomplete input"}','application/json')
 server=HTTPServer(('127.0.0.1',0),H);print(f'http://127.0.0.1:{server.server_port}/',flush=True);server.serve_forever()
if __name__=='__main__':
 ap=argparse.ArgumentParser();ap.add_argument('--images',type=pathlib.Path,required=True);ap.add_argument('--allow-dynamic',action='store_true',help='local explicit opt-in; only use trusted code');a=ap.parse_args();images=json.loads(a.images.read_text())
 if set(images)!=set(GROUP.values())|{'dtrack-server'}:raise SystemExit('Explicit image IDs required for the six local runtime groups')
 if any(not re.fullmatch(r'sha256:[a-f0-9]{64}',v) for v in images.values()):raise SystemExit('Immutable local image IDs only')
 serve(images,a.allow_dynamic)

