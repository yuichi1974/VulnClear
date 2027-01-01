"""New full-archive loopback intake test against known exact public originals; no engine execution."""
import pathlib,tempfile,sys,subprocess,json,re,http.client,urllib.request,hashlib
root=pathlib.Path(__file__).parent
pins=json.loads((root/'product-pins.json').read_text());target=sys.argv[1];p=pins[target]
url='https://codeload.github.com/'+p['repo']+'/tar.gz/'+p['commit']
with tempfile.TemporaryDirectory() as tmp:
 d=pathlib.Path(tmp);archive=d/'product.tar.gz';h=hashlib.sha256();n=0
 with urllib.request.urlopen(url,timeout=90) as r,archive.open('wb') as out:
  while True:
   b=r.read(1024*1024)
   if not b:break
   n+=len(b);assert n<=350*1024*1024;h.update(b);out.write(b)
 assert n==p['bytes'] and h.hexdigest()==p['sha256']
 imagefile=d/'images.json';imagefile.write_text(json.dumps({k:'sha256:'+'0'*64 for k in ['llvm','blint','dotnet','zap','dtrack-client','dtrack-server']}))
 child=subprocess.Popen([sys.executable,str(root/'runner.py'),'--images',str(imagefile)],stdout=subprocess.PIPE,text=True)
 try:
  origin=child.stdout.readline().strip().rstrip('/');port=int(origin.rsplit(':',1)[1])
  c=http.client.HTTPConnection('127.0.0.1',port,timeout=600);c.request('GET','/');r=c.getresponse();assert r.status==200;page=r.read().decode();c.close()
  token=re.search("'X-VC-Token':'([^']+)'",page)[1]
  with archive.open('rb') as body:
   c=http.client.HTTPConnection('127.0.0.1',port,timeout=600)
   c.request('POST','/project-preflight',body,headers={'Origin':origin,'X-VC-Token':token,'X-VC-Name':target+'.tar.gz','Content-Length':str(n)})
   r=c.getresponse();payload=r.read();assert r.status==200,(r.status,payload[:100]);c.close()
  result=json.loads(payload);assert result['sourceSha256']==p['sha256'] and result['counts']['regular']==p['regular']
  assert result['nativeExecution'] is False and result['wholeProductParity'] is False
  print('VC_FULL_UPLOAD '+json.dumps({'target':target,'result':result,'exactOriginalMatch':True,'scope':'entire source archive local HTTP intake only; no native engine execution of full product'},separators=(',',':')),flush=True)
 finally:child.terminate();child.wait(timeout=5)
