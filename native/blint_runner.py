"""Public validation adapter, official BLint API, local binary only."""
import contextlib,hashlib,importlib.metadata,json,os,pathlib,sys,tempfile
def main():
 raw=sys.stdin.buffer.read(8*1024*1024+1)
 if not 64<=len(raw)<=8*1024*1024 or raw[:4]!=b'\x7fELF':raise ValueError("ELF only for this proof")
 if importlib.metadata.version('blint')!='4.2.4':raise ValueError("version")
 with tempfile.TemporaryDirectory() as d:
  p=pathlib.Path(d)/'input.bin';p.write_bytes(raw);p.chmod(0o400)
  with open(os.devnull,'w') as sink,contextlib.redirect_stdout(sink),contextlib.redirect_stderr(sink):
   from blint.api import sbom
   r=sbom(str(p),deep=False,use_blintdb=False,jobs=1,quiet=True)
  if r.coverage.get('units',{}).get('executables')!=1 or not r.bom:raise RuntimeError("incomplete")
  print(json.dumps({'schema':'vulnclear-official-engine/1','engine':'blint','version':'4.2.4','inputSha256':hashlib.sha256(raw).hexdigest(),'coverage':r.coverage['units'],'bom':r.bom,'settings':{'deep':False,'blintdb':False,'jobs':1}},separators=(',',':')))
if __name__=='__main__':main()
