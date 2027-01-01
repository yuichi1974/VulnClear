"""One-time explicit provisioning on a user-owned Linux Docker host; never called by uploads."""
import argparse,hashlib,json,pathlib,subprocess,sys,tempfile,urllib.request
ROOT=pathlib.Path(__file__).resolve().parent
GROUPS=('llvm','dotnet','blint','zap','dtrack-client')
DOCKER=['docker','--host','unix:///var/run/docker.sock']
BOMSH_URL='https://raw.githubusercontent.com/omnibor/bomsh/5823f7db7e5bd958e4ff868ae6ea79a7d871bb07/scripts/bomsh_create_bom.py'
BOMSH_SHA='904e64b48307cd7ef330a4bbd622623871653c85e97767174bdc655b9fc2b91d'
SERVER='dependencytrack/apiserver@sha256:13ef5f62b41e3c6a2a3bf401b7bb8d34da15b28c29cde425a2ccbf13643e026c'
def prepare(out):
 if out.exists():raise SystemExit('Manifest exists; choose a new path to avoid replacing a verified image set')
 with tempfile.TemporaryDirectory() as temp:
  import shutil
  d=pathlib.Path(temp)/'native';shutil.copytree(ROOT/'native',d,ignore=shutil.ignore_patterns('__pycache__','bomsh_create_bom.py'))
  with urllib.request.urlopen(BOMSH_URL,timeout=90) as r:raw=r.read(8*1024*1024+1)
  if len(raw)>8*1024*1024 or hashlib.sha256(raw).hexdigest()!=BOMSH_SHA:raise RuntimeError('Pinned upstream source mismatch')
  (d/'bomsh_create_bom.py').write_bytes(raw)
  images={}
  for group in GROUPS:
   tag='vulnclear-local-candidate:'+group
   subprocess.run(DOCKER+['build','--tag',tag,'-f',str(d/('Dockerfile.'+group)),str(d)],check=True)
   images[group]=subprocess.check_output(DOCKER+['image','inspect','--format','{{.Id}}',tag],text=True).strip()
  subprocess.run(DOCKER+['pull',SERVER],check=True)
  images['dtrack-server']=subprocess.check_output(DOCKER+['image','inspect','--format','{{.Id}}',SERVER],text=True).strip()
 import re
 if any(not re.fullmatch(r'sha256:[a-f0-9]{64}',v) for v in images.values()):raise RuntimeError('Image ID mismatch')
 with out.open('x') as f:json.dump(images,f,indent=2);f.write('\n')
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--manifest',type=pathlib.Path,default=ROOT/'images.json')
 p.add_argument('--prepare',action='store_true',help='Explicitly download/build pinned public runtime prerequisites on this host')
 a=p.parse_args()
 if not a.prepare:p.error('Provisioning requires explicit --prepare; normal analysis does not provision.')
 prepare(a.manifest)
 print('Manifest created. To run locally: python3 runner.py --images '+str(a.manifest))
