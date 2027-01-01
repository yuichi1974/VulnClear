"""Harmless local malformed-input controls, no exploit execution, no Docker or outbound requests."""
import io,json,tarfile,tempfile,pathlib,subprocess,sys,http.client,re,unittest,runner
from project_preflight import scan
def archive():
 b=io.BytesIO()
 with tarfile.open(fileobj=b,mode='w:gz') as t:
  x=b'// harmless';m=tarfile.TarInfo('product/test.c');m.size=len(x);t.addfile(m,io.BytesIO(x))
 return b.getvalue()
class HostControls(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.d=tempfile.TemporaryDirectory()
  path=pathlib.Path(cls.d.name)/'images.json';path.write_text(json.dumps({k:'sha256:'+'0'*64 for k in ['llvm','blint','dotnet','zap','dtrack-client','dtrack-server']}))
  cls.proc=subprocess.Popen([sys.executable,str(pathlib.Path(__file__).with_name('runner.py')),'--images',str(path)],stdout=subprocess.PIPE,text=True)
  cls.origin=cls.proc.stdout.readline().strip().rstrip('/');cls.port=int(cls.origin.rsplit(':',1)[1])
  c=http.client.HTTPConnection('127.0.0.1',cls.port,timeout=10);c.request('GET','/');r=c.getresponse();assert r.status==200
  cls.page=r.read().decode();cls.token=re.search("'X-VC-Token':'([^']+)'",cls.page)[1];c.close()
 @classmethod
 def tearDownClass(cls):
  cls.proc.terminate();cls.proc.wait(timeout=5);cls.proc.stdout.close();cls.d.cleanup()
 def post(self,over=None,extra=(),data=None,path='/project-preflight'):
  data=archive() if data is None else data
  base={'Host':f'127.0.0.1:{self.port}','Content-Length':str(len(data)),'Origin':self.origin,'X-VC-Token':self.token,'X-VC-Name':'project.tar.gz'}
  base.update(over or {})
  c=http.client.HTTPConnection('127.0.0.1',self.port,timeout=10)
  c.putrequest('POST',path,skip_host=True,skip_accept_encoding=True)
  for k,v in list(base.items())+list(extra):c.putheader(k,v)
  c.endheaders(data);r=c.getresponse();status=r.status;body=r.read();c.close();return status,body
 def test_valid(self):
  status,body=self.post();self.assertEqual(status,200);self.assertFalse(json.loads(body)['nativeExecution'])
 def test_duplicate_security_headers(self):
  for k,v in [('Origin',self.origin),('X-VC-Token',self.token),('Host',f'127.0.0.1:{self.port}')]:
   with self.subTest(k=k):self.assertEqual(self.post(extra=[(k,v)])[0],403)
 def test_duplicate_framing(self):
  for k,v in [('Content-Length',str(len(archive()))),('X-VC-Name','other.tar.gz'),('X-VC-Dynamic','no')]:
   extra=[(k,v)] if k!='X-VC-Dynamic' else [(k,v),(k,v)]
   with self.subTest(k=k):self.assertEqual(self.post(extra=extra)[0],400)
 def test_illegal_length(self):
  for x in ['+1','0','0001','-1','9999999999']:
   with self.subTest(x=x):self.assertEqual(self.post({'Content-Length':x},data=b'')[0],400)
 def test_encoding(self):self.assertEqual(self.post(extra=[('Transfer-Encoding','chunked')])[0],400)
 def test_dynamic_off(self):
  self.assertIn('id="dynamic" type="checkbox" disabled',self.page)
  self.assertEqual(self.post({'X-VC-Dynamic':'yes','X-VC-Name':'x.c'},data=b'int main(){return 0;}',path='/analyze')[0],400)
 def test_bad_archive(self):self.assertEqual(self.post(data=b'not gzip')[0],400)
 def test_large_elf_guards(self):
  for data,headers in [(b'x'*64,{}),(b'\x7fELF'+b'\x00'*60,{}),(b'x'*64,{'X-VC-Dynamic':'yes'}),(b'',{'Content-Length':str(runner.MAX_ELF+1)})]:
   with self.subTest(headers=headers):self.assertEqual(self.post({'X-VC-Name':'sample.elf',**headers},data=data,path='/analyze-elf')[0],400)
 def test_json_finite(self):
  for n in ['NaN','1e999','-1e999','Infinity']:
   with self.subTest(n=n):
    with self.assertRaises(ValueError):runner.strict_json(('{"n":'+n+'}').encode())
 def test_worker_termination(self):
  with tempfile.TemporaryFile() as f:
   f.write(b'invalid');f.seek(0)
   with self.assertRaises(ValueError):runner.isolated_preflight(f,7,'x.tar.gz')
if __name__=='__main__':unittest.main()
