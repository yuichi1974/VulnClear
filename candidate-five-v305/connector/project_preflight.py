"""Bounded read-only project archive inspection. No extraction or engine execution."""
import hashlib,io,pathlib,stat,tarfile,zipfile
MAX_COMPRESSED=350*1024*1024
MAX_EXPANDED=2*1024*1024*1024
MAX_MEMBERS=250000
def scan(file,size,name):
 if not 0<size<=MAX_COMPRESSED:raise ValueError("project input size")
 sha=hashlib.sha256();read=0
 while True:
  chunk=file.read(1024*1024)
  if not chunk:break
  read+=len(chunk);sha.update(chunk)
  if read>size:raise ValueError("source size mismatch")
 if read!=size:raise ValueError("source size mismatch")
 file.seek(0);counts={k:0 for k in ('regular','directories','linksNotFollowed','c','cpp','headers','csharp','java','elf','nuget','assets','har','sbomNames','largeFiles')};n=0;expanded=0;names=set()
 def member(path,size,kind,head):
  nonlocal n,expanded
  n+=1
  if n>MAX_MEMBERS:raise ValueError("member limit")
  path=path.rstrip('/')
  if len(path)>1024 or path.startswith('/') or '\\' in path or ':' in path or any(x in ('','.','..') for x in path.split('/')) or any(ord(c)<32 for c in path):raise ValueError("unsafe archive name")
  if path in names:raise ValueError("duplicate archive path")
  names.add(path)
  if kind=='directory':counts['directories']+=1;return
  if kind=='link':counts['linksNotFollowed']+=1;return
  if kind!='regular':raise ValueError("special archive entry")
  expanded+=size
  if expanded>MAX_EXPANDED or size<0:raise ValueError("expanded limit")
  counts['regular']+=1;counts['largeFiles']+=int(size>8*1024*1024)
  lower=path.lower()
  for k,suffix in [('c',('.c',)),('cpp',('.cpp','.cc','.cxx','.c++')),('headers',('.h','.hpp','.hh','.hxx')),('csharp',('.cs',)),('java',('.java',)),('nuget',('.nupkg',)),('assets',('project.assets.json',)),('har',('.har',)),('sbomNames',('.cdx.json','.spdx.json','.bom.json'))]:
   if lower.endswith(suffix):counts[k]+=1
  if head()==b'\x7fELF':counts['elf']+=1
 if name.lower().endswith(('.tar.gz','.tgz')):
  with tarfile.open(fileobj=file,mode='r|gz') as t:
   for x in t:
    kind='directory' if x.isdir() else 'link' if x.issym() or x.islnk() else 'regular' if x.isfile() else 'special'
    member(x.name,x.size,kind,lambda: t.extractfile(x).read(4))
 elif name.lower().endswith('.zip'):
  with zipfile.ZipFile(file) as z:
   if len(z.infolist())>MAX_MEMBERS:raise ValueError("member limit")
   for x in z.infolist():
    mode=stat.S_IFMT(x.external_attr>>16)
    kind='directory' if x.is_dir() else 'link' if mode==stat.S_IFLNK else 'regular' if mode in (0,stat.S_IFREG) else 'special'
    if x.flag_bits&1 or x.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):raise ValueError("unsupported ZIP entry")
    def head():
     with z.open(x) as f:return f.read(4)
    member(x.filename,x.file_size,kind,head)
 else:raise ValueError("project archive format")
 return {'schema':'vulnclear-project-preflight/1','sourceSha256':sha.hexdigest(),'compressedBytes':size,'expandedRegularBytes':expanded,'counts':counts,'nativeExecution':False,'wholeProductParity':False,'requiresBuildContext':True}

