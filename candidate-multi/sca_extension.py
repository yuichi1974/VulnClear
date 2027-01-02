"""Add two official SCA engines to the existing VulnClear local bridge.
Preparation only downloads official public tools/DB; analysis has no network.
Original Docker image archives are never loaded, built or executed.
"""
import argparse, gzip, hashlib, io, json, pathlib, re, subprocess, sys, tempfile, shutil, urllib.request, tarfile, os
import runner
SCA=('syft','trivy')
VERSIONS={'syft':'1.58.0','trivy':'0.77.0'}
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
 v='1.58.0'
else:
 pathlib.Path('/tmp/trivy-cache').mkdir()
 pathlib.Path('/tmp/trivy-cache/db').symlink_to('/opt/vc-db/db',target_is_directory=True)
 args=['trivy','image','--input',str(path),'--cache-dir','/tmp/trivy-cache','--scanners','vuln','--skip-db-update','--skip-java-db-update','--offline-scan','--skip-version-check','--disable-telemetry','--cache-backend','memory','--list-all-pkgs','--format','json','--timeout','120s']
 v='0.77.0'
with tempfile.TemporaryFile() as out:
 subprocess.run(args,env=env,stdout=out,stderr=sys.stderr,check=True,timeout=150)
 out.seek(0);raw_report=out.read(6*1024*1024+1)
if len(raw_report)>6*1024*1024:raise ValueError('report size')
report=json.loads(raw_report)
if engine=='syft' and (report.get('descriptor',{}).get('version')!=v or not isinstance(report.get('artifacts'),list)):raise ValueError('Syft format/version')
if engine=='trivy' and (report.get('SchemaVersion')!=2 or not isinstance(report.get('Results'),list)):raise ValueError('Trivy report')
print(json.dumps({'schema':'vulnclear-native-sca/1','engine':engine,'version':v,'inputSha256':hashlib.sha256(data).hexdigest(),'configuration':'offline-docker-archive-v1','report':report},separators=(',',':')))
'''.replace('import gzip,hashlib,io,json,os,pathlib,subprocess,sys','import gzip,hashlib,io,json,os,pathlib,subprocess,sys,tempfile')
DF='''FROM ghcr.io/anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03 AS syft
FROM ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
LABEL com.vulnclear.sca.versions="syft-1.58.0_trivy-0.77.0"
COPY --from=syft /syft /usr/local/bin/syft
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
RUN trivy --version | grep -Eq "^Version:[[:space:]]+0[.]77[.]0[[:space:]]*$" && trivy image --cache-dir /opt/vc-db --download-db-only --no-progress
COPY entry.py /opt/vc-entry.py
ENTRYPOINT ["python3","-I","/opt/vc-entry.py"]
'''
TRIVY_IMAGE='ghcr.io/aquasecurity/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36'
SYFT_RELEASE='https://github.com/anchore/syft/releases/download/v1.58.0/'
def download_release(name,path,max_bytes):
 with urllib.request.urlopen(SYFT_RELEASE+name,timeout=60) as r, path.open('xb') as f:
  total=0
  while True:
   b=r.read(1024*1024)
   if not b:break
   total+=len(b)
   if total>max_bytes:raise ValueError('release download limit')
   f.write(b)
def verify_upstream(p):
 cosign=shutil.which('cosign')
 if not cosign:raise ValueError('Install a trusted cosign before preparing SCA engines')
 issuer='https://token.actions.githubusercontent.com'
 subprocess.run([cosign,'verify','--certificate-identity-regexp',r'https://github\.com/aquasecurity/trivy/\.github/workflows/.+','--certificate-oidc-issuer',issuer,TRIVY_IMAGE],check=True,timeout=180,stdout=subprocess.DEVNULL)
 print('VC_TRIVY_IMAGE_SIGNATURE_OK',TRIVY_IMAGE,flush=True)
 stem='syft_1.58.0';checks=stem+'_checksums.txt';bundle=checks+'.sigstore.json'
 # Only qualified Linux amd64 here. Do not silently substitute other architectures.
 if os.uname().machine!='x86_64':raise ValueError('SCA signature verification currently qualified on Linux x86_64 only')
 asset=stem+'_linux_amd64.tar.gz'
 for n,limit in [(checks,1024*1024),(bundle,1024*1024),(asset,100*1024*1024)]:download_release(n,p/n,limit)
 subprocess.run([cosign,'verify-blob','--bundle',str(p/bundle),'--certificate-identity-regexp',r'https://github\.com/anchore/syft/\.github/workflows/.+','--certificate-oidc-issuer',issuer,str(p/checks)],check=True,timeout=180)
 matches=[line.split() for line in (p/checks).read_text().splitlines() if line.split() and line.split()[-1].lstrip('*')==asset]
 if len(matches)!=1 or not re.fullmatch('[a-f0-9]{64}',matches[0][0]) or hashlib.sha256((p/asset).read_bytes()).hexdigest()!=matches[0][0]:raise ValueError('Syft signed checksum mismatch')
 with tarfile.open(p/asset,'r:gz') as tar:
  files=[m for m in tar.getmembers() if m.isfile() and m.name in ('syft','./syft')]
  if len(files)!=1 or files[0].size>100*1024*1024:raise ValueError('Syft signed archive contents')
  expected=hashlib.sha256(tar.extractfile(files[0]).read()).hexdigest()
 print('VC_SYFT_RELEASE_SIGNATURE_OK',matches[0][0],flush=True)
 return expected
def prepare(manifest):
 if manifest.exists(): raise ValueError('choose a new manifest, preserve prior one')
 with tempfile.TemporaryDirectory() as d:
  p=pathlib.Path(d)
  expected=verify_upstream(p)
  (p/'Dockerfile').write_text(DF);(p/'entry.py').write_text(ENTRY);(p/'.dockerignore').write_text('*\n!Dockerfile\n!entry.py\n')
  subprocess.run(DOCKER+['build','--tag','vulnclear-local-sca:1',str(p)],check=True,timeout=600)
  ref=subprocess.check_output(DOCKER+['image','inspect','--format','{{.Id}}','vulnclear-local-sca:1'],text=True).strip()
  runner.authed_image(ref)
  cid=subprocess.check_output(DOCKER+['create','--network=none',ref],text=True,timeout=30).strip()
  try:
   subprocess.run(DOCKER+['cp',cid+':/usr/local/bin/syft',str(p/'verified-syft')],check=True,timeout=30)
   if hashlib.sha256((p/'verified-syft').read_bytes()).hexdigest()!=expected:raise ValueError('Container Syft binary differs from signed release')
  finally:subprocess.run(DOCKER+['rm',cid],check=True,timeout=30,stdout=subprocess.DEVNULL)
  print('VC_SYFT_RUNTIME_BINARY_MATCH',expected,flush=True)
 verify_sca_image(ref)
 return ref
def verify_sca_image(ref):
 ref=runner.authed_image(ref)
 label=runner.cli(['image','inspect','--format','{{index .Config.Labels "com.vulnclear.sca.versions"}}',ref]).decode().strip()
 if label!='syft-1.58.0_trivy-0.77.0':raise ValueError('Rebuild with --prepare-sca and use the new manifest')
 for engine,args in [('syft',['version']),('trivy',['--version'])]:
  name='vulnclear-local-version-'+runner.secrets.token_hex(12)
  try:
   flags=runner.container_flags(name,mem='512m')
   out=runner.cli(flags+['--entrypoint','/usr/local/bin/'+engine,ref,*args],timeout=30).decode()
   if not re.search(r'^Version:[ \t]+'+re.escape(VERSIONS[engine])+r'[ \t]*$',out,re.M):raise ValueError('Unexpected engine binary version')
  finally:runner.cleanup(name)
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
  sca_versions=None
  try:
   verify_sca_image(images['sca'])
  except (KeyError,ValueError,RuntimeError,subprocess.SubprocessError,OSError,UnicodeError):
   images.pop('sca',None)
   print('Syft/Trivy disabled: prepare a verified new image and manifest before reconnecting.',file=sys.stderr)
  else:
   install()
   sca_versions=VERSIONS
  from direct_bridge import serve
  for i in images.values():runner.authed_image(i)
  serve(images['blint'],images=images,allow_dynamic=a.allow_dynamic,sca_versions=sca_versions)
