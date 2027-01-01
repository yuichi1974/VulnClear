"""Local container adapter. Source-only controlled configuration, never whole-product equivalence."""
import base64, hashlib, json, os, pathlib, re, subprocess, sys, tempfile, io, zipfile
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args,env=None):
    p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=45,env=env)
    if len(p.stdout)>4*1024*1024:raise RuntimeError("output limit")
    return p
def require(p):
    if p.returncode:raise RuntimeError("tool failed")
    return p
def filehash(p): return sha(pathlib.Path(p).read_bytes())
def sources(raw):
    if not raw.startswith(b"PK\x03\x04"):return {"input.c":raw}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        items=z.infolist();out={};names=set()
        if not 1<=len(items)<=32 or sum(x.file_size for x in items)>8*1024*1024:raise ValueError("archive limit")
        for i in items:
            if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,100}',i.filename) or i.filename in names or i.flag_bits&1 or (i.external_attr>>16)&0o170000 not in (0,0o100000):raise ValueError("unsafe entry")
            names.add(i.filename)
            if i.filename.endswith(('.c','.h')):out[i.filename]=z.read(i)
            elif i.filename not in ('LICENSE','LICENSE.txt','README.md'):raise ValueError("unsupported file")
        if not 1<=sum(n.endswith('.c') for n in out)<=8:raise ValueError("source count")
        return out
def main():
    engine=sys.argv[1]; raw=sys.stdin.buffer.read(8*1024*1024+1)
    if not raw or len(raw)>8*1024*1024: raise ValueError("input limit")
    with tempfile.TemporaryDirectory() as t:
        os.chdir(t); files=sources(raw); names=sorted(n for n in files if n.endswith('.c'));
        for n,b in files.items():pathlib.Path(n).write_bytes(b)
        ver=require(run(['clang-19','--version'])).stdout.decode().splitlines()[0]
        if '19.1.7' not in ver: raise RuntimeError('unpinned clang')
        commands=[]; extras={}; record={'schema':'vulnclear-llvm-native-proof/1','engine':engine,'version':ver,'inputName':'source-package','inputSha256':sha(raw),'sourceHashes':{n:sha(b) for n,b in files.items()}}
        def call(args,required=True,env=None):
            commands.append(args); r=run(args,env);return require(r) if required else r
        if engine in ('clang','clang-static-analyzer'):
            results=[call(['clang-19','-I.','-fsyntax-only' if engine=='clang' else '--analyze',n],False) for n in names]
            if any(x.returncode for x in results):raise RuntimeError('compile/analyzer incomplete')
            p=subprocess.CompletedProcess([],0,b'\n'.join(x.stdout for x in results))
            # Preserve primary input binding; v290 source receipt normalizer expects a matching member hash.
            record['sourceHashes']['source-package']=sha(raw)
            scope='Selected C translation units and supplied flat headers with fixed compiler settings; not whole product configuration'
        elif engine in ('asan','ubsan','llvm-cov'):
            flags=['-fsanitize='+('address' if engine=='asan' else 'undefined'),'-fno-sanitize-recover=all'] if engine!='llvm-cov' else ['-fprofile-instr-generate','-fcoverage-mapping']
            call(['clang-19','-O0','-g',*flags,'-fno-omit-frame-pointer','-I.',*names,'-o','program'])
            record['sourceHashes']['generated-program']=filehash('program')
            p=call(['./program'],False,{**os.environ,'LLVM_PROFILE_FILE':'profile.raw','ASAN_OPTIONS':'detect_leaks=0'})
            marker=b'ERROR: AddressSanitizer:' if engine=='asan' else b'runtime error:'
            if engine=='llvm-cov':
                require(p);call(['llvm-profdata-19','merge','-sparse','profile.raw','-o','profile.data'])
                p=call(['llvm-cov-19','export','program','-instr-profile=profile.data'])
                cov=json.loads(p.stdout);record.update(profileSha256=filehash('profile.data'),totals=cov['data'][0]['totals'])
            else:
                record['diagnosticObserved']=marker in p.stdout
                if p.returncode and not record['diagnosticObserved']:raise RuntimeError('execution incomplete')
                if p.returncode<0:raise RuntimeError('signal terminated')
            scope='Explicitly authorized standalone C program, no arguments; observed paths only; no leak checks'
        else: raise ValueError('unknown LLVM engine')
        record.update(configuration=commands,scope=scope,exit=p.returncode,outputSha256=sha(p.stdout),diagnosticText=p.stdout.decode(errors='replace')[:16000] if engine!='llvm-cov' else '')
        print(json.dumps({'raw':record,'nativeOutputBase64':base64.b64encode(p.stdout).decode(),'artifacts':extras},separators=(',',':')))
if __name__=='__main__':main()
