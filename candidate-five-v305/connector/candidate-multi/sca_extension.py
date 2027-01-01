"""Add two official SCA engines to the existing VulnClear local bridge.
Preparation only downloads official public tools/DB; analysis has no network.
Original Docker image archives are never loaded, built or executed.
"""
import argparse, gzip, hashlib, io, json, pathlib, re, subprocess, sys, tempfile
import runner
SCA=('syft','trivy')
VERSIONS={'syft':'1.38.2','trivy':'0.68.2'}
DOCKER=runner.DOCKER
ENTRY=r'''
import gzip,hashlib,io,json,os,pathlib,subprocess,sys
engine=sys.argv[1]
data=sys.stdin.buffer.read(8*1024*1024+1)
if not 1<=len(data)<=8*1024*1024:raise ValueError('input size')
# Decompression happens inside the sandbox. Never extract tar onto host or load into Docker.
if data[:2]==b'\x1f\x8b':
 with gzip.GzipFile(fileobj=io.BytesIO(data)) as f:raw=f.read(96*1024*1024+1)
else:raw=data
if len(raw)>96*1024*1024:raise ValueError('expanded size')
path=pathlib.Path('/tmp/input.tar');path.write_bytes(raw)
env=dict(os.environ,HOME='/tmp',XDG_CACHE_HOME='/tmp',SYFT_CHECK_FOR_APP_UPDATE='false',SYFT_FILE_METADATA_SELECTION='none')
if engine=='syft':
 args=['syft','scan','docker-archive:'+str(path),'-o','syft-json']
 v='1.38.2'
else:
 pathlib.Path('/tmp/trivy-cache').mkdir()
 pathlib.Path('/tmp/trivy-cache/db').symlink_to('/opt/vc-db/db',target_is_directory=True)
 args=['trivy','image','--input',str(path),'--cache-dir','/tmp/trivy-cache','--scanners','vuln','--skip-db-update','--skip-java-db-update','--offline-scan','--skip-version-check','--disable-telemetry','--cache-backend','memory','--list-all-pkgs','--format','json','--timeout','120s']
 v='0.68.2'
with tempfile.TemporaryFile() as out:
 subprocess.run(args,env=env,stdout=out,stderr=sys.stderr,check=True,timeout=150)
 out.seek(0);raw_report=out.read(6*1024*1024+1)
if len(raw_report)>6*1024*1024:raise ValueError('report size')
report=json.loads(raw_report)
if engine=='syft' and (report.get('descriptor',{}).get('version')!=v or not isinstance(report.get('artifacts'),list)):raise ValueError('Syft format/version')
if engine=='trivy' and (report.get('SchemaVersion')!=2 or not isinstance(report.get('Results'),list)):raise ValueError('Trivy report')
print(json.dumps({'schema':'vulnclear-native-sca/1','engine':engine,'version':v,'inputSha256':hashlib.sha256(data).hexdigest(),'configuration':'offline-docker-archive-v1','report':report},separators=(',',':')))
'''.replace('import gzip,hashlib,io,json,os,pathlib,subprocess,sys','import gzip,hashlib,io,json,os,pathlib,subprocess,sys,tempfile')
DF='''FROM ghcr.io/anchore/syft:v1.38.2@sha256:63a159108794114992136692c92155c7694f259aca814a92c187a4e025754b00 AS syft
FROM aquasec/trivy:0.68.2@sha256:05d0126976bdedcd0782a0336f77832dbea1c81b9cc5e4b3a5ea5d2ec863aca7 AS trivy
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
COPY --from=syft /syft /usr/local/bin/syft
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
RUN syft version && trivy --version && trivy image --cache-dir /opt/vc-db --download-db-only --no-progress
COPY entry.py /opt/vc-entry.py
ENTRYPOINT ["python3","-I","/opt/vc-entry.py"]
'''
def prepare(manifest):
 if manifest.exists(): raise ValueError('choose a new manifest, preserve prior one')
 with tempfile.TemporaryDirectory() as d:
  p=pathlib.Path(d);(p/'Dockerfile').write_text(DF);(p/'entry.py').write_text(ENTRY)
  subprocess.run(DOCKER+['build','--tag','vulnclear-local-sca:1',str(p)],check=True)
 ref=subprocess.check_output(DOCKER+['image','inspect','--format','{{.Id}}','vulnclear-local-sca:1'],text=True).strip()
 runner.authed_image(ref)
 return ref
def install():
 old=runner.plan
 def plan(name,data,dynamic=False):
  if name.lower().endswith(('.docker.tar','.docker.tar.gz')):
   if not 1<=len(data)<=runner.MAX or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',name):raise ValueError('file limit')
   if not (data[:2]==b'\x1f\x8b' or len(data)>512 and data[257:262]==b'ustar'):raise ValueError('Docker archive required')
   return [(e,[e]) for e in SCA]
  return old(name,data,dynamic)
 runner.plan=plan
 old_execute=runner.execute
 def execute(engine,args,data,images):
  if engine!='trivy':return old_execute(engine,args,data,images)
  ref=runner.authed_image(images['sca']);name='vulnclear-local-'+runner.secrets.token_hex(12)
  flags=runner.container_flags(name,mem='4g')
  flags[flags.index('/tmp:rw,nosuid,nodev,exec,size=512m,mode=1777')]='/tmp:rw,nosuid,nodev,noexec,size=1536m,mode=1777'
  try:
   b=runner.cli(flags+['-i',ref,*args],data,timeout=240)
   return {'engine':engine,'status':'executed','runtimeDigest':ref.split(':')[1],'inputSha256':runner.sha(data),'result':json.loads(b),'rawOutputSha256':runner.sha(b)}
  finally:runner.cleanup(name)
 runner.execute=execute
 runner.GROUP.update({e:'sca' for e in SCA})
 runner.ALL=tuple(runner.GROUP)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--images',type=pathlib.Path);p.add_argument('--prepare-sca',type=pathlib.Path);p.add_argument('--allow-dynamic',action='store_true');a=p.parse_args()
 if not a.images:p.error('--images required (existing manifest)')
 images=json.loads(a.images.read_text())
 if a.prepare_sca:
  images['sca']=prepare(a.prepare_sca)
  with a.prepare_sca.open('x') as f:json.dump(images,f)
 else:
  install()
  from direct_bridge import serve
  for i in images.values():runner.authed_image(i)
  serve(images['blint'],images=images,allow_dynamic=a.allow_dynamic)

