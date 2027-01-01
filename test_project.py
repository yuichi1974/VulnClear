import io,tarfile,zipfile,unittest,hashlib
from project_preflight import scan
def arc(items):
 b=io.BytesIO()
 with tarfile.open(fileobj=b,mode='w:gz') as t:
  for name,data in items:
   i=tarfile.TarInfo(name);i.size=len(data);t.addfile(i,io.BytesIO(data))
 return b.getvalue()
class P(unittest.TestCase):
 def test_normal(self):
  d=arc([('product/a.c',b'int f(void){return 1;}'),('product/b.cpp',b'// test'),('product/data.bin',b'\x7fELFtest')])
  r=scan(io.BytesIO(d),len(d),'product.tar.gz');self.assertEqual(r['counts']['regular'],3);self.assertEqual(r['counts']['elf'],1);self.assertEqual(r['sourceSha256'],hashlib.sha256(d).hexdigest());self.assertFalse(r['nativeExecution'])
 def test_path_reject(self):
  for name in ('../a.c','/a.c','x/../a.c','x\\a.c'):
   d=arc([(name,b'x')])
   with self.assertRaises(ValueError):scan(io.BytesIO(d),len(d),'product.tgz')
 def test_duplicate(self):
  d=arc([('x/a.c',b'a'),('x/a.c',b'b')])
  with self.assertRaises(ValueError):scan(io.BytesIO(d),len(d),'product.tgz')
 def test_zip(self):
  b=io.BytesIO()
  with zipfile.ZipFile(b,'w') as z:z.writestr('product/x.cs','class X{}');z.writestr('product/x.h','//header')
  d=b.getvalue();r=scan(io.BytesIO(d),len(d),'product.zip');self.assertEqual(r['counts']['csharp'],1);self.assertFalse(r['wholeProductParity'])
if __name__=='__main__':unittest.main()
