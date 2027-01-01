"""Public validation adapter for passive offline HAR only. No target access."""
import hashlib,json,pathlib,subprocess,sys,tempfile,time,urllib.request,urllib.parse
raw=sys.stdin.buffer.read(8*1024*1024+1)
if not 0<len(raw)<=8*1024*1024:raise ValueError('size')
har=json.loads(raw); entries=har['log']['entries']
if not isinstance(entries,list) or not 1<=len(entries)<=1000:raise ValueError('entry count')
with tempfile.TemporaryDirectory() as t:
 p=pathlib.Path(t)/'input.har';p.write_bytes(raw)
 def call(part,kind,op,**params):
  u='http://127.0.0.1:8090/JSON/'+part+'/'+kind+'/'+op+'/?'+urllib.parse.urlencode(params)
  with urllib.request.urlopen(u,timeout=5) as r:
   b=r.read(8*1024*1024+1)
   if len(b)>8*1024*1024:raise RuntimeError('response limit')
   x=json.loads(b)
   if 'code' in x:raise RuntimeError('api error')
   return x
 with open(pathlib.Path(t)/'zap.log','wb') as log:
  proc=subprocess.Popen(['/zap/zap.sh','-daemon','-silent','-host','127.0.0.1','-port','8090','-dir',t,'-config','api.disablekey=true','-config','autoupdate.checkOnStart=false'],stdout=log,stderr=subprocess.STDOUT)
  try:
   end=time.monotonic()+90
   while True:
    try:version=call('core','view','version')['version'];break
    except Exception:
     if proc.poll() is not None or time.monotonic()>end:raise RuntimeError('startup')
     time.sleep(1)
   call('core','action','setMode',mode='safe')
   call('pscan','action','setScanOnlyInScope',onlyInScope='false')
   call('exim','action','importHar',filePath=str(p),sendRequests='false',maxMessages=1000)
   end=time.monotonic()+90;empty=0
   while empty<3:
    empty=empty+1 if int(call('pscan','view','recordsToScan')['recordsToScan'])==0 else 0
    if time.monotonic()>end:raise RuntimeError('incomplete')
    time.sleep(1)
   a=call('alert','view','alerts',start=0,count=5000)['alerts']
   if len(a)>=5000:raise RuntimeError('alert limit')
   counts={}
   for x in a:
    k=(str(x['pluginId']),str(x['risk']),str(x['confidence']));counts[k]=counts.get(k,0)+1
   print(json.dumps({'engine':'OWASP ZAP','version':version,'inputSha256':hashlib.sha256(raw).hexdigest(),'entries':len(entries),'alerts':[dict(ruleId=k[0],risk=k[1],confidence=k[2],count=v) for k,v in sorted(counts.items())]},separators=(',',':')))
  finally:
   proc.terminate()
   try:proc.wait(timeout=10)
   except subprocess.TimeoutExpired:proc.kill();proc.wait()
