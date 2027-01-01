"""Read-only, separately resource-bounded parser. No native engine execution."""
import os,sys,json,resource,pathlib
resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,512*1024**2))
resource.setrlimit(resource.RLIMIT_CPU,(90,90))
resource.setrlimit(resource.RLIMIT_FSIZE,(65536,65536))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
resource.setrlimit(resource.RLIMIT_NOFILE,(32,32))
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
import project_preflight
fd,size,name=int(sys.argv[1]),int(sys.argv[2]),sys.argv[3]
with os.fdopen(fd,'rb') as f:result=project_preflight.scan(f,size,name)
print(json.dumps(result,separators=(',',':')))
