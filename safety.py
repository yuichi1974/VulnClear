"""Boundary controls and safe synthetic adversarial inputs only. No exploitation."""
import io,json,pathlib,sys,zipfile,stat,subprocess,hashlib,os
import runner
def z(items,compression=zipfile.ZIP_DEFLATED):
 b=io.BytesIO()
 with zipfile.ZipFile(b,'w',compression=compression) as f:
  for n,v in items:f.writestr(n,v)
 return b.getvalue()
def entry(name,mode):
 i=zipfile.ZipInfo(name);i.create_system=3;i.external_attr=mode<<16;return i
valid=b'int main(void){return 0;}'
rejects=[
 ('empty','x.c',b''),('large','x.c',b'a'*(runner.MAX+1)),('traversal_name','../x.c',valid),('NUL','x.c',b'a\x00b'),('invalid_UTF8','x.cs',b'\xff'),('bad_zip','x.csrc.zip',b'PK\x03\x04'),
 ('traversal_zip','x.csrc.zip',z([('../x.c',valid)])),('absolute_zip','x.csrc.zip',z([('/x.c',valid)])),('nested_zip','x.csrc.zip',z([('src/x.c',valid)])),('symlink_zip','x.csrc.zip',z([(entry('x.c',stat.S_IFLNK|0o777),b'other')])),('duplicate_zip','x.csrc.zip',z([('x.c',valid),('X.c',valid)])),('unknown_file','x.csrc.zip',z([('x.c',valid),('run.sh',b'# no')])),('no_c','x.csrc.zip',z([('x.h',b'/* header */')])),('too_many_units','x.csrc.zip',z([(f'x{i}.c',valid) for i in range(9)])),('expanded_limit','x.csrc.zip',z([('x.c',b'a'*(9*1024*1024))])),('ratio_limit','x.csrc.zip',z([('x.c',b'a'*(2*1024*1024))])),('bad_nupkg','x.nupkg',b'PK\x03\x04'),('missing_manifest','x.nupkg',z([('x.txt',b'abc')])),('bad_package_zip_path','x.nupkg',z([('x.nuspec',b'<package/>'),('../x',b'no')])),('bad_elf','x',b'\x7fELF'),('zero_json','x.json',b'{}'),('duplicate_json','x.json',b'{"bomFormat":"CycloneDX","bomFormat":"CycloneDX","components":[{}]}'),('nonfinite_json','x.json',b'{"bomFormat":"CycloneDX","components":[NaN]}'),('deep_json','x.json',b'['*90+b'0'+b']'*90),('empty_har','x.har',b'{"log":{"entries":[]}}'),('empty_bom','x.json',b'{"bomFormat":"CycloneDX","components":[]}'),('unsupported','x.exe',b'MZabc'),('generic_zip','x.zip',z([('x.c',valid)]))]
for label,name,data in rejects:
 try:runner.plan(name,data)
 except (ValueError,TypeError,UnicodeError,zipfile.BadZipFile,RecursionError):print('VC_REJECT '+label,flush=True)
 else:raise RuntimeError('accepted invalid '+label)
assert [e for e,_ in runner.plan('x.c',valid)]==['clang','clang-static-analyzer','omnibor']
assert {e for e,_ in runner.plan('x.csrc.zip',z([('x.c',valid)]),True)}=={'clang','clang-static-analyzer','omnibor','asan','ubsan','llvm-cov'}
assert runner.plan('x.nupkg',z([('x.nuspec',b'<package/>'),('lib/a.dll',b'metadata')]))==[('nuget',['package'])]
assert runner.plan('x.cdx.json',b'{"bomFormat":"CycloneDX","components":[{"name":"x"}]}')==[('dependency-track',[])]
# Verify actual container constraints, using a harmless telemetry program.
image='python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76'
subprocess.run(['docker','pull',image],check=True)
id=subprocess.check_output(['docker','image','inspect','--format','{{.Id}}',image],text=True).strip()
code="""import json,os,pathlib
status=dict((s.split(':',1)[0],s.split(':',1)[1].strip()) for s in open('/proc/self/status') if ':' in s)
assert os.getuid()==65534 and int(status['CapEff'],16)==0 and status['NoNewPrivs']=='1'
assert all(l.split()[1]!='00000000' for l in open('/proc/net/route').read().splitlines()[1:] if l.strip())
assert not pathlib.Path('/var/run/docker.sock').exists()
assert pathlib.Path('/sys/fs/cgroup/memory.max').read_text().strip()=='2147483648'
assert pathlib.Path('/sys/fs/cgroup/pids.max').read_text().strip()=='192'
assert pathlib.Path('/sys/fs/cgroup/cpu.max').read_text().split()[0]=='200000'
assert pathlib.Path('/tmp').is_dir()
# Validate mount metadata without writing outside the scratch directory.
roots=[l for l in open('/proc/mounts') if l.split()[1]=='/']
assert roots and 'ro' in roots[0].split()[3].split(',')
p=pathlib.Path('/tmp/probe');p.write_text('test');assert p.read_text()=='test';p.unlink()
print(json.dumps({'nonroot':True,'capabilitiesZero':True,'noNewPrivileges':True,'noDefaultRoute':True,'noDockerSocket':True,'memoryLimit':True,'pidLimit':True,'cpuLimit':True,'readOnlyRoot':True,'writableScratch':True}))"""
name='vc-safety-proof'
raw=runner.cli(runner.container_flags(name)+['--user','65534:65534','--entrypoint','python3',id,'-c',code],timeout=60)
checks=json.loads(raw);assert all(checks.values())
assert not subprocess.check_output(['docker','ps','-a','--filter','name=^/'+name+'$','--format','{{.Names}}']).strip()
print('VC_SAFETY '+json.dumps({'negativeInputs':len(rejects),'containerControls':checks,'automaticCleanup':True,'scope':'finite boundary and runtime configuration tests; not proof against arbitrary hostile code or Docker/kernel defects'}),flush=True)
