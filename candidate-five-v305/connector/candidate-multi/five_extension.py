"""Candidate connector for official file scanners. Local, read-only and offline.
Not a production-verified connector. Provision images explicitly, never during a request.
"""
import pathlib,re,sys,json
import runner
import sca_extension

VERSIONS={'osv-scalibr':'0.5.3','component-detection':'bdf41de7c39f3bd04bb8d84dbfcdc4907cb17e56','retire-js':'6.1.3','auditable-info':'0.5.4','scancode':'32.5.0'}
def install(images):
 sca_extension.install()
 enabled={e for e in VERSIONS if e in images}
 old_plan,old_exec=runner.plan,runner.execute
 def plan(name,data,dynamic=False):
  if not 1<=len(data)<=runner.MAX or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}',name):raise ValueError('file limit/name')
  n=name.lower()
  extra=[]
  if n=='requirements.txt' and 'osv-scalibr' in enabled:
   runner.safe_text(data);extra.append(('osv-scalibr',[name]))
  if n.endswith('.npm-project.zip') and 'component-detection' in enabled:
   validate_npm(data);extra.append(('component-detection',[name]))
  if n.endswith('.js') and 'retire-js' in enabled:
   runner.safe_text(data);extra.append(('retire-js',[name]))
  if data[:4]==b'\x7fELF' and 'auditable-info' in enabled:
   if len(data)<64 or data[4] not in (1,2) or data[5] not in (1,2) or data[6]!=1:raise ValueError('ELF header')
   extra.append(('auditable-info',[name]))
  if (n.endswith(('.c','.h','.cs','.js','.txt','.md','.py')) or n in ('license','notice')) and 'scancode' in enabled:
   runner.safe_text(data);extra.append(('scancode',[name]))
  if extra:
   try: base=old_plan(name,data,dynamic)
   except ValueError as e:
    if str(e)!='unsupported or empty format':raise
    base=[]
   return base+extra
  return old_plan(name,data,dynamic)
 def execute(engine,args,data,images):
  if engine not in VERSIONS:return old_exec(engine,args,data,images)
  ref=runner.authed_image(images[engine]);name='vulnclear-local-'+runner.secrets.token_hex(12)
  flags=runner.container_flags(name,mem='3g',pids='128')
  flags[flags.index('/tmp:rw,nosuid,nodev,exec,size=512m,mode=1777')]='/tmp:rw,nosuid,nodev,noexec,size=768m,mode=1777'
  try:
   raw=runner.cli(flags+['--user','65534:65534','-e','HOME=/tmp','-i',ref,engine,*args],data,timeout=240)
   result=runner.strict_json(raw)
   if result.get('inputSha256')!=runner.sha(data) or result.get('engine')!=engine or result.get('version')!=VERSIONS[engine]:raise ValueError('receipt mismatch')
   return {'engine':engine,'status':'executed','runtimeDigest':ref.split(':')[1],'inputSha256':runner.sha(data),'result':result,'rawOutputSha256':runner.sha(raw)}
  finally:runner.cleanup(name)
 runner.plan,runner.execute=plan,execute
 runner.GROUP.update({e:e for e in VERSIONS});runner.ALL=tuple(runner.GROUP)
def validate_npm(data):
 import io,zipfile,stat
 with zipfile.ZipFile(io.BytesIO(data)) as z:
  entries=z.infolist()
  if len(entries)!=2 or {x.filename for x in entries}!={'package.json','package-lock.json'}:raise ValueError('two original npm metadata files required')
  for x in entries:
   if x.flag_bits&1 or x.file_size>2*1024*1024 or stat.S_IFMT(x.external_attr>>16) not in (0,stat.S_IFREG):raise ValueError('npm metadata limit/type')
   if x.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):raise ValueError('compression')
   if not isinstance(runner.strict_json(z.read(x)),dict):raise ValueError('npm JSON object')
if __name__=='__main__':
 import argparse
 p=argparse.ArgumentParser();p.add_argument('--images',type=pathlib.Path,required=True);p.add_argument('--allow-dynamic',action='store_true');a=p.parse_args()
 images=json.loads(a.images.read_text())
 for ref in images.values():runner.authed_image(ref)
 install(images)
 from direct_bridge import serve
 serve(images['blint'],images=images,allow_dynamic=a.allow_dynamic)
