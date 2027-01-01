"""Build selected C translation units into a static library with fixed flags; official bomsh."""
import base64, hashlib, io, json, os, pathlib, re, subprocess, sys, tempfile, zipfile
def sha(b):return hashlib.sha256(b).hexdigest()
def oid(p):
 b=p.read_bytes();return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
tool=pathlib.Path(__file__).resolve().with_name('bomsh_create_bom.py')
pin='904e64b48307cd7ef330a4bbd622623871653c85e97767174bdc655b9fc2b91d'
def run(args):return subprocess.run(args,check=True,timeout=45,stdout=subprocess.PIPE,stderr=subprocess.STDOUT).stdout
def selected(raw):
 if not raw.startswith(b'PK\x03\x04'):return {'input.c':raw}
 with zipfile.ZipFile(io.BytesIO(raw)) as z:
  entries=z.infolist()
  if not 1<=len(entries)<=32 or sum(x.file_size for x in entries)>8*1024*1024:raise ValueError('archive limit')
  names=set();out={}
  for e in entries:
   if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,100}',e.filename) or e.filename in names or e.flag_bits&1 or (e.external_attr>>16)&0o170000 not in (0,0o100000):raise ValueError('unsafe entry')
   names.add(e.filename)
   if e.filename.endswith(('.c','.h')):out[e.filename]=z.read(e)
   elif e.filename not in ('LICENSE','LICENSE.txt','README.md'):raise ValueError('unsupported file in ZIP')
  if not any(n.endswith('.c') for n in out) or len([n for n in out if n.endswith('.c')])>8:raise ValueError('source count')
  return out
def main():
 raw=sys.stdin.buffer.read(8*1024*1024+1)
 if not raw or len(raw)>8*1024*1024 or sha(tool.read_bytes())!=pin:raise ValueError('input/tool mismatch')
 files=selected(raw)
 with tempfile.TemporaryDirectory() as td:
  d=pathlib.Path(td);os.chdir(d)
  for name,b in files.items():(d/name).write_bytes(b)
  commands=[];pairs=[];objects=[]
  for name in sorted(n for n in files if n.endswith('.c')):
   obj=name[:-2]+'.o';dep=name[:-2]+'.d';build=['gcc','-std=c99','-O0','-MMD','-MF',dep,'-c',name,'-o',obj];run(build);commands.append(build);objects.append(obj)
   deps=(d/dep).read_text().replace('\\\n',' ').split(':',1)[1].split()
   if name not in deps or any(n not in files for n in deps):raise ValueError('external project headers unsupported')
   pairs.append((d/obj,[d/n for n in deps],build))
  ar=['ar','rcs','input.a',*objects];run(ar);commands.append(ar);archive=d/'input.a';pairs.append((archive,[d/n for n in objects],ar))
  lines=[]
  for o,inputs,c in pairs:lines.extend([f'outfile: {oid(o)} path: {o}',*[f'infile: {oid(i)} path: {i}' for i in inputs],f'build_cmd: {" ".join(c)}','==== End of raw info for fixed compiler depfile'])
  (d/'raw.sha1').write_text('\n'.join(lines)+'\n')
  run([sys.executable,str(tool),'-r',str(d/'raw.sha1'),'-b',str(d/'omnibor'),'-j',str(d/'tree')])
  meta=d/'omnibor/metadata/bomsh';tree=json.loads(next(p for p in meta.iterdir() if 'treedb' in p.name).read_text());mapping=json.loads(next(p for p in meta.iterdir() if 'doc_mapping' in p.name).read_text())
  for o,inputs,c in pairs:
   h=oid(o);doc=mapping[h];assert set(tree[h]['hash_tree'])=={oid(i) for i in inputs};assert oid(d/'omnibor/objects'/doc[:2]/doc[2:])==doc
  record=dict(sourceCommit='5823f7db7e5bd958e4ff868ae6ea79a7d871bb07',toolSha256=pin,scope='Selected flat C sources, compiler -MMD and static archive; no syscall tracing, system headers or final product runtime',archiveSha256=sha(archive.read_bytes()),artifactGitOid=oid(archive),omniborDocument=mapping[oid(archive)],verifiedGraphNodes=len(pairs),verifiedInputEdges=sum(len(i) for _,i,_ in pairs),compiler=run(['gcc','--version']).decode().splitlines()[0])
  print(json.dumps({'raw':record,'artifacts':{'input.a':base64.b64encode(archive.read_bytes()).decode()},'sourceSha256':sha(raw),'sourceFileHashes':{n:sha(b) for n,b in files.items()},'configuration':commands},separators=(',',':')))
if __name__=='__main__':main()
