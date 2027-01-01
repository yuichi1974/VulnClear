"""Generate real benign GET-only HTTP capture inside network-none disposable Solr container."""
import os,json,subprocess,time,shutil,pathlib,urllib.request,datetime,sys
home=pathlib.Path('/tmp/solrhome');shutil.copytree('/opt/solr/server/solr',home)
env={**os.environ,'SOLR_LOGS_DIR':'/tmp/logs','SOLR_PID_DIR':'/tmp','SOLR_JETTY_HOST':'127.0.0.1','SOLR_HOME':str(home),'SOLR_HOST':'127.0.0.1'}
url='http://127.0.0.1:8983/solr/admin/info/system?wt=json'
pathlib.Path('/tmp/logs').mkdir()
with open('/tmp/start.log','wb') as log:
 proc=subprocess.Popen(['/opt/solr/bin/solr','start','-f','--user-managed','-p','8983','--solr-home',str(home)],env=env,stdout=log,stderr=subprocess.STDOUT)
 try:
  end=time.monotonic()+150
  while True:
   try:
    with urllib.request.urlopen(url,timeout=3) as r:
     raw=r.read(1024*1024+1);assert len(raw)<=1024*1024;headers=list(r.headers.items());status=r.status
    version=json.loads(raw).get('lucene',{}).get('solr-spec-version')
    assert version=='10.1.0',version
    break
   except (OSError,ValueError):
    if proc.poll() is not None or time.monotonic()>end:
     log.flush()
     print(pathlib.Path('/tmp/start.log').read_text(errors='replace')[-12000:],file=sys.stderr)
     for f in pathlib.Path('/tmp/logs').glob('*.log'):
      print(f.name,f.read_text(errors='replace')[-6000:],file=sys.stderr)
     raise RuntimeError('Solr startup failed')
    time.sleep(2)
  entry={'startedDateTime':datetime.datetime.now(datetime.timezone.utc).isoformat(),'time':1,'request':{'method':'GET','url':url,'httpVersion':'HTTP/1.1','cookies':[],'headers':[{'name':'Host','value':'127.0.0.1:8983'}],'queryString':[{'name':'wt','value':'json'}],'headersSize':-1,'bodySize':0},'response':{'status':status,'statusText':'OK','httpVersion':'HTTP/1.1','cookies':[],'headers':[{'name':k,'value':v} for k,v in headers],'content':{'size':len(raw),'mimeType':'application/json','text':raw.decode()},'redirectURL':'','headersSize':-1,'bodySize':len(raw)},'cache':{},'timings':{'send':0,'wait':1,'receive':0}}
  print(json.dumps({'version':version,'har':{'log':{'version':'1.2','creator':{'name':'Local official Solr QA','version':'1'},'entries':[entry]}}},separators=(',',':')))
 finally:
  proc.terminate()
  try:proc.wait(timeout=10)
  except subprocess.TimeoutExpired:proc.kill();proc.wait()
