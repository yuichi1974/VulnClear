import pathlib,subprocess,hashlib,json,urllib.request,tempfile,runner
root=pathlib.Path(__file__).parent;pin=json.loads((root/'asset-pin.json').read_text());path=root/'native/solr.tgz'
h=hashlib.sha256();n=0
try:
 with urllib.request.urlopen(pin['url'],timeout=120) as r,path.open('wb') as f:
  while b:=r.read(1024*1024):
   n+=len(b);assert n<=pin['bytes'];h.update(b);f.write(b)
 assert n==pin['bytes'] and h.hexdigest()==pin['sha256']
 subprocess.run(['docker','build','--build-arg','SOURCE_SHA='+pin['sha256'],'-t','vc-solr:proof','-f','native/Dockerfile.solr','native'],check=True)
finally:path.unlink(missing_ok=True)
subprocess.run(['docker','build','-t','vc-zap:proof','-f','native/Dockerfile.zap','native'],check=True)
def image(tag):return subprocess.check_output(['docker','image','inspect','--format','{{.Id}}',tag],text=True).strip()
prod=image('vc-solr:proof');zap=image('vc-zap:proof')
capture=json.loads(subprocess.check_output(runner.DOCKER+runner.container_flags('vc-solr-get-proof')+[prod],timeout=200))
assert capture['version']=='10.1.0'
har=json.dumps(capture['har'],separators=(',',':')).encode()
r=runner.analyze('solr.har',har,False,{'zap':zap})
entries=(r.get('bundleForV290') or {}).get('entries',[]);assert len(entries)==1 and entries[0]['inputSha256']==runner.sha(har)
raw=json.loads(entries[0]['raw'])
print('VC_SOLR_ZAP '+json.dumps({'product':'Apache Solr 10.1.0','archiveSha256':pin['sha256'],'productImage':prod,'versionReadback':capture['version'],'harSha256':runner.sha(har),'officialZap':raw,'scope':'actual disposable network-none Solr process, single benign GET and offline ZAP passive replay, no active scan or external target','wholeProductParity':False},separators=(',',':')),flush=True)
