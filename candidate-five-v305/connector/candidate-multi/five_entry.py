"""Inside candidate image only. No execution of submitted file contents."""
import hashlib,io,json,os,pathlib,re,subprocess,sys,tempfile,zipfile
V={'osv-scalibr':'0.5.3','component-detection':'bdf41de7c39f3bd04bb8d84dbfcdc4907cb17e56','retire-js':'6.1.3','auditable-info':'0.5.4','scancode':'32.5.0'}
engine,name=sys.argv[1:]
assert engine in V and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}',name)
data=sys.stdin.buffer.read(8*1024*1024+1)
if not 1<=len(data)<=8*1024*1024:raise ValueError('input size')
p=pathlib.Path('/tmp/input');p.mkdir()
if engine=='component-detection':
 with zipfile.ZipFile(io.BytesIO(data)) as z:
  if len(z.infolist())!=2 or set(z.namelist())!={'package.json','package-lock.json'}:raise ValueError('metadata files')
  for i in z.infolist():
   if i.file_size>2*1024*1024:raise ValueError('size')
   b=z.read(i);json.loads(b);(p/i.filename).write_bytes(b)
else:(p/name).write_bytes(data)
result=pathlib.Path('/tmp/result.json')
args={
 'osv-scalibr':['scalibr','--root',str(p),'--extractors','python/requirements','-o','cdx-json='+str(result)],
 'component-detection':['/opt/detector/Microsoft.ComponentDetection','scan','--SourceDirectory',str(p),'--ManifestFile',str(result)],
 'retire-js':['retire','--path',str(p),'--jsrepo','/opt/jsrepository.json','--outputformat','json','--verbose','--exitwith','0'],
 'auditable-info':['rust-audit-info',str(p/name)],
 'scancode':['scancode','--license','--copyright','--json','-',str(p)]
}[engine]
with tempfile.TemporaryFile() as f:
 subprocess.run(args,stdout=f,stderr=sys.stderr,timeout=160,check=True,env=dict(os.environ,HOME='/tmp',XDG_CACHE_HOME='/tmp'))
 f.seek(0)
 if engine in ('osv-scalibr','component-detection'):
  if result.stat().st_size>6*1024*1024:raise ValueError('result size')
  raw=result.read_bytes()
 else:raw=f.read(6*1024*1024+1)
if len(raw)>6*1024*1024:raise ValueError('result size')
x=json.loads(raw)
if engine=='auditable-info' and not isinstance(x.get('packages'),list):raise ValueError('audit metadata missing')
print(json.dumps({'schema':'vulnclear-native-file/1','engine':engine,'version':V[engine],'inputSha256':hashlib.sha256(data).hexdigest(),'configuration':'offline-file-v1','report':x},separators=(',',':')))
