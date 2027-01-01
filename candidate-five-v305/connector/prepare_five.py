"""Explicit candidate image preparation; not called by the analysis server."""
import argparse,json,pathlib,re,subprocess
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--existing',type=pathlib.Path,required=True)
p.add_argument('--output',type=pathlib.Path,required=True)
a=p.parse_args()
root=pathlib.Path(__file__).resolve().parent
images=json.loads(a.existing.read_text())
if not isinstance(images,dict) or 'blint' not in images:
 raise SystemExit('Existing BLint-inclusive image manifest required')
if a.output.resolve()==a.existing.resolve() or a.output.exists():
 raise SystemExit('Choose a new output manifest; existing manifest is not overwritten')
docker=['docker','--host','unix:///var/run/docker.sock']
def inspect(ref):
 out=subprocess.check_output(docker+['image','inspect','--format','{{.Id}}',ref],text=True).strip()
 if not re.fullmatch(r'sha256:[a-f0-9]{64}',out):raise SystemExit('Invalid local immutable image ID')
 return out
for k,v in images.items():
 if not isinstance(v,str) or not re.fullmatch(r'sha256:[a-f0-9]{64}',v) or inspect(v)!=v:raise SystemExit('Existing immutable image mismatch: '+k)
for engine in ['osv-scalibr','component-detection','retire-js','auditable-info','scancode']:
 tag='vulnclear-five-qa:'+engine
 context=root/'candidate-multi'
 subprocess.run(docker+['build','-f',str(context/'dockerfiles'/engine),'-t',tag,str(context)],check=True)
 images[engine]=inspect(tag)
with a.output.open('x') as f:
 json.dump(images,f,sort_keys=True,indent=2)
