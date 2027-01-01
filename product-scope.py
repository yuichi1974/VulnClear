"""Read full public tag archives without executing any product code or writing extracted files.
No private repo or prior fingerprint collection. This is intake/applicability only, NOT parity."""
import hashlib,json,os,pathlib,subprocess,sys,tarfile,tempfile,time,urllib.request
TARGETS={
 'obs-33.0.3':('obsproject/obs-studio','33.0.3'),
 'blender-5.3.0':('blender/blender','v5.3.0'),
 'godot-4.8-stable':('godotengine/godot','4.8-stable'),
 'vlc-3.0.24':('videolan/vlc','3.0.24'),
 'wireshark-5.0.1':('wireshark/wireshark','v5.0.1'),
 'opencv-5.1.0':('opencv/opencv','5.1.0'),
 'cmake-4.5.2':('Kitware/CMake','v4.5.2'),
 'node-26.15.1':('nodejs/node','v26.15.1'),
 'openssh-10.7p2':('openssh/openssh-portable','V_10_7_P2'),
 'solr-10.1.0':('apache/solr','releases/solr/10.1.0')}
target=sys.argv[1];repo,tag=TARGETS[target]
remote='https://github.com/'+repo+'.git'
# Accept the explicit tag only. Prefer dereferenced annotated tag, not a moving branch.
out=subprocess.check_output(['git','ls-remote','--tags',remote,'refs/tags/'+tag,'refs/tags/'+tag+'^{}'],text=True,timeout=90)
refs=dict(x.split()[::-1] for x in out.splitlines())
commit=refs.get('refs/tags/'+tag+'^{}') or refs.get('refs/tags/'+tag)
if not commit or len(commit)!=40 or any(x not in '0123456789abcdef' for x in commit):raise RuntimeError('Exact upstream tag unavailable')
url='https://codeload.github.com/'+repo+'/tar.gz/'+commit
cap=350*1024*1024
with tempfile.TemporaryDirectory() as tmp:
 p=pathlib.Path(tmp)/'source.tar.gz';h=hashlib.sha256();size=0
 with urllib.request.urlopen(url,timeout=90) as r,p.open('wb') as w:
  while True:
   b=r.read(1024*1024)
   if not b:break
   size+=len(b)
   if size>cap:raise RuntimeError('archive cap')
   h.update(b);w.write(b)
 counts={'regularFiles':0,'directories':0,'symlinks':0,'other':0,'c':0,'cpp':0,'headers':0,'csharp':0,'java':0,'nupkg':0,'assets':0,'har':0,'sbomCandidateNames':0,'elf':0,'largeFiles':0};total=0
 with tarfile.open(p,'r|gz') as tf:
  for i in tf:
   if sum(counts[k] for k in ['regularFiles','directories','symlinks','other'])>=250000:raise RuntimeError('archive entry cap')
   if i.isdir():counts['directories']+=1;continue
   if i.issym() or i.islnk():counts['symlinks']+=1;continue
   if not i.isfile():counts['other']+=1;continue
   counts['regularFiles']+=1;total+=i.size
   if total>2*1024*1024*1024:raise RuntimeError('expanded archive cap')
   name=i.name.lower()
   if i.size>8*1024*1024:counts['largeFiles']+=1
   if name.endswith('.c'):counts['c']+=1
   elif name.endswith(('.cc','.cpp','.cxx','.c++')):counts['cpp']+=1
   elif name.endswith(('.h','.hpp','.hh','.hxx')):counts['headers']+=1
   elif name.endswith('.cs'):counts['csharp']+=1
   elif name.endswith('.java'):counts['java']+=1
   elif name.endswith('.nupkg'):counts['nupkg']+=1
   elif name.endswith('project.assets.json'):counts['assets']+=1
   elif name.endswith('.har'):counts['har']+=1
   elif name.endswith(('.cdx.json','.bom.json','.spdx.json')):counts['sbomCandidateNames']+=1
   f=tf.extractfile(i)
   if f and f.read(4)==b'\x7fELF':counts['elf']+=1
 result={'target':target,'repository':repo,'tag':tag,'upstreamCommit':commit,'archiveSha256':h.hexdigest(),'archiveBytes':size,'expandedRegularBytes':total,'counts':counts,'wholeSourceInventory':True,'wholeArchiveSupportedByExistingRunner':False,'why':'tar.gz not accepted by native runner; bounded C and C# inputs, build configuration, binaries/BOM/HAR required as applicable','scope':'read-only exact upstream tag archive; no build or whole-product parity; archive may differ from historical repack'}
 print('VC_PRODUCT '+json.dumps(result,separators=(',',':')),flush=True)
