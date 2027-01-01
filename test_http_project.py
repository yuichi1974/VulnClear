import io,tarfile,tempfile,pathlib,subprocess,sys,json,http.client,re
with tempfile.TemporaryDirectory() as d:
 root=pathlib.Path(__file__).resolve().parent
 f=pathlib.Path(d)/'images.json';f.write_text(json.dumps({k:'sha256:'+'0'*64 for k in ['llvm','blint','dotnet','zap','dtrack-client','dtrack-server']}))
 proc=subprocess.Popen([sys.executable,str(root/'runner.py'),'--images',str(f)],stdout=subprocess.PIPE,text=True)
 try:
  origin=proc.stdout.readline().strip().rstrip('/');port=int(origin.rsplit(':',1)[1])
  c=http.client.HTTPConnection('127.0.0.1',port,timeout=15);c.request('GET','/');r=c.getresponse();page=r.read().decode();c.close()
  token=re.search("'X-VC-Token':'([^']+)'",page)[1]
  b=io.BytesIO()
  with tarfile.open(fileobj=b,mode='w:gz') as t:
   data=b'int f(void){return 1;}';i=tarfile.TarInfo('product/a.c');i.size=len(data);t.addfile(i,io.BytesIO(data))
  def send(o):
   c=http.client.HTTPConnection('127.0.0.1',port,timeout=15);c.request('POST','/project-preflight',b.getvalue(),headers={'Origin':o,'X-VC-Token':token,'X-VC-Name':'product.tar.gz'});r=c.getresponse();v=r.read();c.close();return r.status,v
  assert send('https://untrusted.invalid')[0]==403
  status,raw=send(origin);assert status==200
  report=json.loads(raw);assert report['counts']['c']==1 and report['nativeExecution'] is False
  print('Project preflight local HTTP path passed; not a Docker analysis')
 finally:proc.terminate();proc.wait(timeout=5)
