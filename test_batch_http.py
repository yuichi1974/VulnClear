"""Actual local HTTP controls; Docker unavailable test uses a deliberately absent manifest."""
import unittest,json
from test_security_delta import HostControls
from test_batch import z,C,CS
class BatchHTTP(HostControls):
 def test_batch_real_http_fail_closed(self):
  status,body=self.post({'X-VC-Name':'inputs.vc-input.zip'},data=z([('a.c',C),('b.cs',CS)]),path='/analyze-batch')
  self.assertEqual(status,200)
  result=json.loads(body)
  self.assertFalse(result['allApplicableSuccessful'])
  self.assertIsNone(result['bundleForV290'])
  self.assertEqual(result['executedEngines'],[])
  self.assertEqual(set(result['plannedEngines']),{'clang','clang-static-analyzer','omnibor','roslyn'})
  self.assertFalse(result['cloudExecution'])
 def test_batch_http_rejects(self):
  archive=z([('a.c',C)])
  for headers,data in [({'X-VC-Name':'inputs.zip'},archive),({'X-VC-Name':'inputs.vc-input.zip','X-VC-Dynamic':'yes'},archive),({'X-VC-Name':'inputs.vc-input.zip'},z([('a.c',C),('../bad.c',C)])),({'X-VC-Name':'inputs.vc-input.zip'},b'notzip')]:
   with self.subTest(headers=headers):self.assertEqual(self.post(headers,data=data,path='/analyze-batch')[0],400)
 def test_batch_origin(self):
  self.assertEqual(self.post({'X-VC-Name':'inputs.vc-input.zip','Origin':'https://untrusted.invalid'},data=z([('a.c',C)]),path='/analyze-batch')[0],403)
if __name__=='__main__':unittest.main()
