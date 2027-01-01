"""Official Godot builds repository, strict tag and asset digest; actual released ELF, no execution."""
import pathlib,sys,subprocess,urllib.request,hashlib,json,tempfile,zipfile,re,os
import runner
source='https://api.github.com/repos/godotengine/godot-builds/releases/tags/4.8-stable'
headers={'User-Agent':'VulnClear-public-artifact-QA','Accept':'application/vnd.github+json'}
if os.environ.get('GH_TOKEN'):headers['Authorization']='Bearer '+os.environ['GH_TOKEN']
with urllib.request.urlopen(urllib.request.Request(source,headers=headers),timeout=60) as r:release=json.loads(r.read(4*1024*1024))
assert release['tag_name']=='4.8-stable' and not release['draft']
asset=next(a for a in release['assets'] if a['name']=='Godot_v4.8-stable_linux.x86_64.zip')
assert re.fullmatch(r'sha256:[a-f0-9]{64}',asset.get('digest') or '') and asset['size']<=350*1024**2
url=asset['browser_download_url'];assert url.startswith('https://github.com/godotengine/godot-builds/releases/download/4.8-stable/')
subprocess.run(['docker','build','-t','vc-godot-blint:proof','-f','native/Dockerfile.blint','native'],check=True)
ref=subprocess.check_output(['docker','image','inspect','--format','{{.Id}}','vc-godot-blint:proof'],text=True).strip()
def stable(v):
 if isinstance(v,dict):return {k:stable(x) for k,x in v.items() if k not in ('timestamp','serialNumber')}
 if isinstance(v,list):return sorted((stable(x) for x in v),key=lambda x:json.dumps(x,sort_keys=True))
 return v
with tempfile.TemporaryDirectory() as tmp:
 d=pathlib.Path(tmp);a=d/'godot.zip';h=hashlib.sha256();n=0
 # Token never used on the asset download or passed into a container.
 with urllib.request.urlopen(url,timeout=120) as r,a.open('wb') as f:
  while b:=r.read(1024*1024):
   n+=len(b);assert n<=asset['size'];h.update(b);f.write(b)
 assert n==asset['size'] and 'sha256:'+h.hexdigest()==asset['digest']
 rows=[]
 with zipfile.ZipFile(a) as z:
  for m in z.infolist():
   if m.is_dir():continue
   with z.open(m) as f:
    head=f.read(4)
    if head!=b'\x7fELF':continue
    assert 64<=m.file_size<=runner.MAX_ELF
    p=d/'artifact.elf';member=hashlib.sha256()
    with p.open('wb') as out:
     out.write(head);member.update(head)
     while b:=f.read(1024*1024):out.write(b);member.update(b)
    with p.open('rb') as inp:integrated=runner.analyze_elf_stream(inp,m.file_size,'godot.elf',{'blint':ref})
    raw=json.loads(integrated['bundleForV290']['entries'][0]['raw'])
    with p.open('rb') as inp:direct=json.loads(runner.cli(runner.container_flags('vc-godot-direct')+['-i',ref],source=inp,timeout=300))
    needed=re.findall(r'\(NEEDED\).*?\[([^\]]+)\]',subprocess.check_output(['readelf','-d',str(p)],text=True))
    rows.append({'name':m.filename,'bytes':m.file_size,'sha256':member.hexdigest(),'sameInput':member.hexdigest()==raw['inputSha256']==direct['inputSha256'],'bomEqualOutsideTimestamp':stable(raw['bom'])==stable(direct['bom']),'directDependencyContained':all(x in json.dumps(raw['bom']) for x in needed)})
    p.unlink()
 print('VC_GODOT '+json.dumps({'product':'Godot 4.8-stable','officialAsset':asset['name'],'source':source,'archiveSha256':h.hexdigest(),'rows':rows,'wholeProductParity':False,'scope':'official release ELF full inventory only, direct engine vs streaming adapter'},separators=(',',':')),flush=True)
 assert rows and all(r['sameInput'] and r['bomEqualOutsideTimestamp'] and r['directDependencyContained'] for r in rows)
