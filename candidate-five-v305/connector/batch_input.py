"""Explicit local analysis bundle, never an arbitrary product build or extractor."""
import base64, hashlib, io, json, re, stat, zipfile
MAX_ARCHIVE=16*1024*1024
MAX_FILES=16
MAX_JOBS=24
MAX_REPORT=8*1024*1024
MAX_ARTIFACTS=8*1024*1024
MAX_ORIGINALS=32*1024*1024
def digest(data):return hashlib.sha256(data).hexdigest()
def encoded(value):return json.dumps(value,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def prevalidate(data, dynamic, planner):
 if not 1<=len(data)<=MAX_ARCHIVE:raise ValueError('batch size')
 items=[];names=set();total=0;jobs=0
 with zipfile.ZipFile(io.BytesIO(data)) as z:
  infos=z.infolist()
  if not 1<=len(infos)<=MAX_FILES:raise ValueError('batch count')
  for i in infos:
   n=i.filename
   if i.orig_filename!=n:raise ValueError('truncated ZIP name')
   if not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',n) or n in ('.','..') or n.casefold() in names or n.lower().endswith('.vc-input.zip'):raise ValueError('batch entry name')
   names.add(n.casefold())
   if i.is_dir() or stat.S_IFMT(i.external_attr>>16) not in (0,stat.S_IFREG) or i.flag_bits&1 or i.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):raise ValueError('batch member type')
   total+=i.file_size
   if not 1<=i.file_size<=8*1024*1024 or total>MAX_ARCHIVE or (i.file_size>1024*1024 and i.file_size>200*max(i.compress_size,1)):raise ValueError('batch member size')
   with z.open(i) as f: payload=f.read(i.file_size+1)
   if len(payload)!=i.file_size:raise ValueError('batch length')
   selected=planner(n,payload,dynamic)
   jobs+=len(selected)
   if not selected or jobs>MAX_JOBS:raise ValueError('batch engine count')
   items.append((n,payload,tuple(e for e,_ in selected)))
 return items
def run(data, dynamic, images, planner, analyzer, all_engines):
 # Entire archive and ALL nested formats must pass before any native job.
 items=prevalidate(data,dynamic,planner)
 summaries=[];entries={};artifacts={};artifact_bytes=0;report_bytes=0;original_bytes=sum(len(x[1]) for x in items);complete=True;blocked=False
 executed=set();planned=set()
 for name,payload,selected in items:
  planned.update(selected);source=digest(payload)
  report={'name':name,'sha256':source,'bytes':len(payload),'planned':list(selected),'reports':[],'status':'failed_or_unavailable'}
  try:
   r=analyzer(name,payload,dynamic,images)
   if r.get('sourceSha256')!=source or r.get('cloudExecution') is not False or r.get('wholeProductParity') is not False:raise ValueError('result binding')
   rs=r.get('reports',[])
   if [x.get('engine') for x in rs]!=list(selected) or any(x.get('inputSha256')!=source for x in rs):raise ValueError('engine report binding')
   report['reports']=[{'engine':x['engine'],'status':x.get('status'),'runtimeDigest':x.get('runtimeDigest'),'rawOutputSha256':x.get('rawOutputSha256')} for x in rs]
   successes={x['engine'] for x in rs if x.get('status')=='executed'}
   executed.update(successes)
   batch=r.get('bundleForV290')
   if successes!=set(selected) or r.get('normalizationUnsupported') or not batch:complete=False
   if not batch:
    summaries.append(report);continue
   if batch.get('schema')!='vulnclear-official-engine-report-bundle/1':raise ValueError('bundle schema')
   permitted={source}
   extra=r.get('additionalOriginalsBase64',{})
   for label,value in extra.items():
    if label!='input.a' or not isinstance(value,str) or len(value)>MAX_ARTIFACTS*2:raise ValueError('artifact format')
    blob=base64.b64decode(value,validate=True);h=digest(blob);permitted.add(h)
    if h not in artifacts:
     artifact_bytes+=len(blob)
     if artifact_bytes>MAX_ARTIFACTS or original_bytes+artifact_bytes>MAX_ORIGINALS:raise ValueError('artifact budget')
     artifacts[h]=value
   normalized=batch['entries']
   if not isinstance(normalized,list) or len(normalized)>MAX_JOBS or {e.get('engine') for e in normalized}!=successes-set(r.get('normalizationUnsupported',[])):raise ValueError('normalized engine inventory')
   for e in normalized:
    if e.get('engine') not in successes or e.get('inputSha256') not in permitted:raise ValueError('receipt binding')
    key=tuple(e[k] for k in ('engine','inputSha256','configurationSha256','runtimeDigest'))
    if key in entries:
     if entries[key]!=e:raise ValueError('receipt conflict')
     continue
    report_bytes+=len(encoded(e))+1
    if report_bytes>MAX_REPORT-1024:raise ValueError('receipt budget')
    entries[key]=e
   report['status']='executed' if successes==set(selected) and not r.get('normalizationUnsupported') else 'partial'
  except Exception:
   # Suppress the entire combined export on any binding/limit conflict, not just
   # the last conflicting receipt. The execution summaries remain visible.
   complete=False;blocked=True
   report['status']='output_rejected'
  summaries.append(report)
 bundle={'schema':'vulnclear-official-engine-report-bundle/1','entries':list(entries.values())}
 if blocked or not entries or len(encoded(bundle))>MAX_REPORT:
  bundle=None;artifacts={};complete=False
 return {'schema':'vulnclear-local-native-batch/1','sourceSha256':digest(data),'files':summaries,
  'plannedEngines':sorted(planned),'executedEngines':sorted(executed),'notRun':sorted(set(all_engines)-planned),
  'allApplicableSuccessful':complete,'bundleForV290':bundle,'additionalOriginalsBase64':{h+'-input.a':v for h,v in artifacts.items()},
  'cloudExecution':False,'wholeProductParity':False}

