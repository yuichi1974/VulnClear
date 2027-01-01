"""Read official signed/digest-published release artifacts. Public OSS only, no execution. Failure remains unresolved."""
import sys,json,pathlib,urllib.request,urllib.parse,re,hashlib,tempfile,tarfile,zipfile,subprocess,io
p=pathlib.Path(__file__).parent
target=sys.argv[1]
pins=json.loads((p/'product-pins.json').read_text())
pin=pins[target]
tags={'obs-33.0.3':'33.0.3','blender-5.3.0':'v5.3.0','godot-4.8-stable':'4.8-stable','vlc-3.0.24':'3.0.24','wireshark-5.0.1':'v5.0.1','opencv-5.1.0':'5.1.0','cmake-4.5.2':'v4.5.2','node-26.15.1':'v26.15.1','solr-10.1.0':'releases/solr/10.1.0'}
MAX=600*1024*1024
def get(url,bound):
 req=urllib.request.Request(url,headers={'User-Agent':'VulnClear-public-artifact-QA'})
 with urllib.request.urlopen(req,timeout=90) as f:
  b=f.read(bound+1)
  if len(b)>bound:raise ValueError('response bound')
  return b
def sha_list(url,name,width):
 for line in get(url,2*1024*1024).decode().splitlines():
  m=re.match(r'^([0-9a-fA-F]{'+str(width)+r'})\s+\*?(\S+)\s*$',line)
  if m and m.group(2).rsplit('/',1)[-1]==name:return m.group(1).lower()
 raise ValueError('checksum absent')
if target=='node-26.15.1':
 name='node-v26.15.1-linux-x64.tar.xz';base='https://nodejs.org/dist/v26.15.1/'
 url=base+name;digest=sha_list(base+'SHASUMS256.txt',name,64);algo='sha256';source=base+'SHASUMS256.txt'
elif target=='blender-5.3.0':
 name='blender-5.3.0-linux-x64.tar.xz';base='https://download.blender.org/release/Blender5.3/'
 url=base+name;digest=sha_list(base+'blender-5.3.0.sha256',name,64);algo='sha256';source=base+'blender-5.3.0.sha256'
elif target=='solr-10.1.0':
 name='solr-10.1.0.tgz';base='https://archive.apache.org/dist/solr/solr/10.1.0/'
 url=base+name;source=url+'.sha512';s=get(source,4096).decode();m=re.search(r'(?i)\b[0-9a-f]{128}\b',s)
 if not m:raise ValueError('SHA512 absent')
 digest=m.group().lower();algo='sha512'
else:
 source='https://api.github.com/repos/'+pin['repo']+'/releases/tags/'+urllib.parse.quote(tags[target],safe='')
 release=json.loads(get(source,4*1024*1024));assert release['tag_name']==tags[target] and not release['draft']
 candidates=[a for a in release['assets'] if re.search(r'(linux|ubuntu|\.deb)',a['name'],re.I) and re.search(r'(x86[_-]?64|amd64|x64)',a['name'],re.I) and re.search(r'(\.tar\.(?:gz|xz)|\.zip|\.deb)$',a['name'],re.I) and not re.search(r'(debug|symbols|headless|mono|template)',a['name'],re.I) and a['size']<=MAX and re.fullmatch(r'sha256:[a-f0-9]{64}',a.get('digest') or '')]
 if not candidates:raise ValueError('no suitable digest-published Linux binary asset')
 a=sorted(candidates,key=lambda a:a['size'])[0];name=a['name'];url=a['browser_download_url'];digest=a['digest'].split(':')[1];algo='sha256'
 assert url.startswith('https://github.com/'+pin['repo']+'/releases/download/')
with tempfile.TemporaryDirectory() as td:
 path=pathlib.Path(td)/name;h=hashlib.new(algo);sha=hashlib.sha256();n=0
 with urllib.request.urlopen(url,timeout=120) as r,path.open('wb') as f:
  while b:=r.read(1024*1024):
   n+=len(b);assert n<=MAX;h.update(b);sha.update(b);f.write(b)
 assert h.hexdigest()==digest
 count={'regular':0,'elf':0,'jar':0,'pe':0,'other':0,'elfWithin8MiB':0};elf=[];expanded=0
 def member(n,s,fp):
  global expanded
  count['regular']+=1;expanded+=s;assert count['regular']<=300000 and expanded<=6*1024**3
  head=fp.read(4)
  if head==b'\x7fELF':
   count['elf']+=1;record={'name':n,'size':s}
   if s<=8*1024**2:
    count['elfWithin8MiB']+=1;data=head+fp.read();record['sha256']=hashlib.sha256(data).hexdigest()
   elf.append(record)
  elif n.endswith('.jar'):count['jar']+=1
  elif head[:2]==b'MZ':count['pe']+=1
  else:count['other']+=1
 if name.endswith('.zip'):
  with zipfile.ZipFile(path) as z:
   for m in z.infolist():
    if not m.is_dir():
     with z.open(m) as f:member(m.filename,m.file_size,f)
 elif name.endswith('.deb'):
  proc=subprocess.Popen(['dpkg-deb','--fsys-tarfile',str(path)],stdout=subprocess.PIPE)
  with tarfile.open(fileobj=proc.stdout,mode='r|') as t:
   for m in t:
    if m.isfile():member(m.name,m.size,t.extractfile(m))
  assert proc.wait()==0
 else:
  with tarfile.open(path,mode='r|*') as t:
   for m in t:
    if m.isfile():member(m.name,m.size,t.extractfile(m))
 print('VC_RELEASE_ARTIFACT '+json.dumps({'target':target,'asset':name,'officialDigestSource':source,'digestAlgorithm':algo,'officialDigest':digest,'sha256':sha.hexdigest(),'bytes':n,'expanded':expanded,'counts':count,'elf':elf,'scope':'official distribution artifact inventory only, not engine parity; no extracted files or execution','wholeProductParity':False},separators=(',',':')),flush=True)
