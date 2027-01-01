"""Public validation adapter, official BLint API, local binary only."""
import contextlib,hashlib,importlib.metadata,json,os,pathlib,sys,tempfile
def main():
 if importlib.metadata.version('blint')!='4.2.4':raise ValueError("version")
 with tempfile.TemporaryDirectory() as d:
  p=pathlib.Path(d)/'input.bin';h=hashlib.sha256();n=0
  with p.open('wb') as out:
   while chunk:=sys.stdin.buffer.read(1024*1024):
    n+=len(chunk)
    if n>320*1024*1024:raise ValueError('ELF size limit')
    h.update(chunk);out.write(chunk)
  with p.open('rb') as f:head=f.read(64)
  if len(head)<64 or head[:4]!=b'\x7fELF' or head[4] not in (1,2) or head[5] not in (1,2) or head[6]!=1:raise ValueError('ELF header')
  p.chmod(0o400)
  with open(os.devnull,'w') as sink,contextlib.redirect_stdout(sink),contextlib.redirect_stderr(sink):
   from blint.api import sbom
   r=sbom(str(p),deep=False,use_blintdb=False,jobs=1,quiet=True)
  if r.coverage.get('units',{}).get('executables')!=1 or not r.bom:raise RuntimeError("incomplete")
  print(json.dumps({'schema':'vulnclear-official-engine/1','engine':'blint','version':'4.2.4','inputSha256':h.hexdigest(),'coverage':r.coverage['units'],'bom':r.bom,'settings':{'deep':False,'blintdb':False,'jobs':1}},separators=(',',':')))
if __name__=='__main__':main()
