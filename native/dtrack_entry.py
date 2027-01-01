"""Fresh offline DTrack API instance only. No external server, no vulnerability-feed claim."""
import base64,hashlib,json,secrets,socket,sys,time
from urllib import request,parse,error
raw=sys.stdin.buffer.read(8*1024*1024+1)
if not raw or len(raw)>8*1024*1024:raise ValueError('BOM limit')
bom=json.loads(raw)
if bom.get('bomFormat')!='CycloneDX' or not isinstance(bom.get('components'),list) or not 1<=len(bom['components'])<=1000:raise ValueError('CycloneDX component limit')
BASE='http://127.0.0.1:8080'
assert all(line.split()[1]!='00000000' for line in open('/proc/net/route').read().splitlines()[1:] if line.strip())
def call(path,method='GET',data=None,ct=None,token=None):
 h={}
 if ct:h['Content-Type']=ct
 if token:h['Authorization']='Bearer '+token
 with request.urlopen(request.Request(BASE+path,data=data,headers=h,method=method),timeout=15) as r:
  b=r.read(8*1024*1024+1)
  if len(b)>8*1024*1024:raise ValueError('response limit')
  return b
def form(path,data):return call(path,'POST',parse.urlencode(data).encode(),'application/x-www-form-urlencoded')
def get(path,token):return json.loads(call(path,token=token))
deadline=time.monotonic()+300
while True:
 try:version=json.loads(call('/api/version'));break
 except Exception:
  if time.monotonic()>deadline:raise RuntimeError('not ready')
  time.sleep(3)
if version.get('version')!='4.14.0':raise RuntimeError('wrong version')
password='VcLocal!'+secrets.token_hex(24)+'aA9'
form('/api/v1/user/forceChangePassword',{'username':'admin','password':'admin','newPassword':password,'confirmPassword':password})
token=form('/api/v1/user/login',{'username':'admin','password':password}).decode().strip()
name='isolated-local-product';v='1'
payload={'projectName':name,'projectVersion':v,'autoCreate':True,'bom':base64.b64encode(raw).decode()}
job=json.loads(call('/api/v1/bom','PUT',json.dumps(payload).encode(),'application/json',token))['token']
deadline=time.monotonic()+180
while get('/api/v1/bom/token/'+job,token).get('processing') is not False:
 if time.monotonic()>deadline:raise RuntimeError('incomplete import')
 time.sleep(2)
p=get('/api/v1/project/lookup?'+parse.urlencode({'name':name,'version':v}),token)
records=get('/api/v1/component/project/'+p['uuid']+'?pageNumber=1&pageSize=1001',token)
if not isinstance(records,list) or len(records)>1000:raise ValueError('response count')
# Preserve original official records. Do not infer equality from component count.
result={'version':version['version'],'bomSha256':hashlib.sha256(raw).hexdigest(),'records':records,'declaredComponentCount':len(bom['components']),'readbackComponentCount':len(records),'scope':'offline official inventory ingest/readback; no live feeds, policies or completeness assertion'}
print(json.dumps(result,separators=(',',':')))
