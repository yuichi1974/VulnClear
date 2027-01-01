"""Finite safe input/receipt tests; mock analyzer does not establish engine execution."""
import unittest,io,zipfile,json,stat,base64
import batch_input as b
import runner
C=b'int main(void){return 0;}'
CS=b'public class A {}'
def z(rows):
 f=io.BytesIO()
 with zipfile.ZipFile(f,'w',zipfile.ZIP_DEFLATED) as out:
  for n,d in rows:out.writestr(n,d)
 return f.getvalue()
def mock(name,data,dynamic,images):
 h=b.digest(data);p=runner.plan(name,data,dynamic);keys=[e for e,_ in p];entries=[];artifact={}
 for e in keys:
  primary=h
  if e=='omnibor':
   a=b'ar'+data;primary=b.digest(a);artifact['input.a']=base64.b64encode(a).decode()
  entries.append({'engine':e,'inputSha256':primary,'configurationSha256':'1'*64,'runtimeDigest':'2'*64,'raw':'{}'})
 return {'sourceSha256':h,'cloudExecution':False,'wholeProductParity':False,'reports':[{'engine':e,'status':'executed','inputSha256':h} for e in keys],'bundleForV290':{'schema':'vulnclear-official-engine-report-bundle/1','entries':entries},'additionalOriginalsBase64':artifact,'normalizationUnsupported':[]}
class Batch(unittest.TestCase):
 def run_batch(self,rows,dynamic=False,analyzer=mock):return b.run(z(rows),dynamic,{},runner.plan,analyzer,runner.ALL)
 def test_union(self):
  r=self.run_batch([('a.c',C),('b.cs',CS)])
  self.assertTrue(r['allApplicableSuccessful']);self.assertEqual(len(r['bundleForV290']['entries']),4)
  self.assertFalse(r['cloudExecution']);self.assertFalse(r['wholeProductParity']);self.assertNotIn('asan',r['executedEngines'])
  self.assertEqual(len(r['additionalOriginalsBase64']),1)
 def test_dynamic(self):self.assertEqual(len(self.run_batch([('a.c',C)],True)['executedEngines']),6)
 def test_dedup(self):self.assertEqual(len(self.run_batch([('a.c',C),('b.c',C)])['bundleForV290']['entries']),3)
 def test_conflict(self):
  def f(n,d,*x):
   r=mock(n,d,*x)
   if n=='b.c':r['bundleForV290']['entries'][0]['raw']='{"changed":true}'
   return r
  r=self.run_batch([('a.c',C),('b.c',C)],analyzer=f)
  self.assertFalse(r['allApplicableSuccessful']);self.assertIsNone(r['bundleForV290'])
 def test_per_file_failure(self):
  def f(n,d,*x):
   if n=='a.c':raise RuntimeError()
   return mock(n,d,*x)
  r=self.run_batch([('a.c',C),('b.cs',CS)],analyzer=f);self.assertFalse(r['allApplicableSuccessful']);self.assertEqual(r['executedEngines'],['roslyn']);self.assertIsNone(r['bundleForV290'])
 def test_no_partial_execution_before_prevalidation(self):
  calls=[]
  with self.assertRaises(ValueError):self.run_batch([('a.c',C),('bad.txt',b'no')],analyzer=lambda *x:calls.append(x))
  self.assertEqual(calls,[])
 def test_names_types_limits(self):
  link=zipfile.ZipInfo('link.c');link.create_system=3;link.external_attr=(stat.S_IFLNK|0o777)<<16
  for rows in [[('../a.c',C)],[('/a.c',C)],[('a.c',C),('A.c',C)],[(link,C)],[('x.vc-input.zip',b'zip')],[('a.c',b'')],[(f'{i}.cs',CS) for i in range(17)],[(f'{i}.c',C) for i in range(9)],[('large.c',b'a'*(2*1024*1024))]]:
   with self.subTest(rows=str([r[0] for r in rows])):
    with self.assertRaises(ValueError):self.run_batch(rows)
 def test_bad_binding(self):
  def f(*args):
   x=mock(*args);x['bundleForV290']['entries'][0]['inputSha256']='0'*64;return x
  self.assertIsNone(self.run_batch([('a.c',C)],analyzer=f)['bundleForV290'])
 def test_missing_receipt(self):
  def f(*args):
   x=mock(*args);x['bundleForV290']['entries'].pop();return x
  self.assertIsNone(self.run_batch([('a.c',C)],analyzer=f)['bundleForV290'])
if __name__=='__main__':unittest.main()
