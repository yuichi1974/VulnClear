// Report adapters for the eleven pinned, independently exercised official interfaces.
// Imported reports are untrusted; hashes bind bytes, not runner authenticity.
export const sha256=async bytes=>Array.from(new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('')
const hash=s=>sha256(new TextEncoder().encode(s))
const hex=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s)
const text=(s,max=2048)=>{
  if(typeof s!=='string'||s.length>max)throw Error('Invalid official text');
  return s.replace(/[\x00-\x1f\x7f]/g,' ');
};
const json=x=>JSON.stringify(x);
const arr=(x,max=10000)=>{if(!Array.isArray(x)||x.length>max)throw Error('Invalid official array');return x};
const integer=(x,min=0)=>{if(!Number.isSafeInteger(x)||x<min)throw Error('Invalid official number');return x};
function row(kind,identity,observation){return{kind,identity,observation}}
export async function nativeReceipt(engine,raw,context){
 if(typeof raw!=='string'||new TextEncoder().encode(raw).byteLength>8*1024*1024||!hex(context?.inputSha256)||
    !hex(context?.configurationSha256)||!hex(context?.runtimeDigest))throw Error('Unbound native result');
 const report=JSON.parse(raw), input=context.inputSha256, records=[];
 let version,scope;
 if(['syft','trivy'].includes(engine)){
   if(report.schema!=='vulnclear-native-sca/1'||report.engine!==engine||report.inputSha256!==input||
      report.configuration!=='offline-docker-archive-v1'||report.version!==(engine==='syft'?'1.38.2':'0.68.2'))throw Error('SCA input mismatch');
   version=report.version;scope='Official offline Docker archive package inventory; reported vulnerabilities are candidates, not product impact';
   const x=report.report, present=new Set();
   function component(name,v,purl,type,location){
     const n=text(name),ver=text(v),url=text(purl??''),t=text(type??'');if(!n||!ver)throw Error('Missing package identity');
     const apk=t==='apk'||t==='alpine'||url.startsWith('pkg:apk/');
     const id=apk?json([n,ver,'apk']):json([n,ver,url,t]),obs='Official archive package candidate; version and shipment not independently confirmed';
     if(!present.has(id)){records.push(row('component-candidate',id,obs));present.add(id)}
     records.push(row('provenance',id,json({type:t,purl:url,location:text(location??'',4096)})));
   }
   if(engine==='syft'){
     if(x?.descriptor?.name!=='syft'||x.descriptor.version!==version)throw Error('Syft report descriptor');
     for(const c of arr(x.artifacts)){
       const locations=arr(c.locations??[],256);
       if(!locations.length)component(c.name,c.version,c.purl,c.type,'');
       for(const l of locations)component(c.name,c.version,c.purl,c.type,l.path??'');
     }
   }else{
     if(x?.SchemaVersion!==2)throw Error('Trivy report schema');
     for(const r of arr(x.Results,1000)){
       for(const c of arr(r.Packages??[]))component(c.Name,c.Version,c.Identifier?.PURL,r.Type,c.FilePath??r.Target??'');
       for(const v of arr(r.Vulnerabilities??[]))records.push(row('vulnerability-candidate',json([text(v.VulnerabilityID,256),text(v.PkgName),text(v.InstalledVersion)]),json({target:text(r.Target??''),fixedVersion:text(v.FixedVersion??''),severity:text(v.Severity??''),source:text(v.PrimaryURL??'')})));
     }
   }
   if(records.length>16000)throw Error('SCA output limit');
 }else if(engine==='nuget'){
   if(report.inputSha256!==input||!['NuGet.Packaging','NuGet.ProjectModel'].includes(report.engine))throw Error('NuGet input mismatch');
   version=text(report.engineVersion,256);
   scope='Official NuGet package or restored-target identity; package presence/shipment not established';
   if(report.engine==='NuGet.Packaging'){
     const name=text(report.name),v=text(report.version);
     records.push(row('component-candidate',json(['nuget-package',name,v]),'Official package metadata; distribution candidate'));
     for(const d of arr(report.dependencies))records.push(row('dependency-edge',json([name,v,text(d.framework),text(d.name),text(d.range)]),'Declared dependency range; not resolved runtime version'));
   }else{
     for(const c of arr(report.records)){const name=text(c.name),v=text(c.version);
       records.push(row('component-candidate',json(['nuget-assets',text(c.kind),name,v,text(c.framework),c.runtime==null?'':text(c.runtime)]),'Resolved restore-target identity; not confirmed shipped or loaded'));
       for(const d of arr(c.dependencies))records.push(row('dependency-edge',json([name,v,text(c.framework),text(d.name),text(d.range)]),'Reported dependency range'));
     }
   }
 }else if(engine==='roslyn'){
   if(report.engine!=='Roslyn'||report.inputSha256!==input)throw Error('Roslyn input mismatch');
   version=text(report.engineVersion,256);scope='Single-source compiler/SDK analyzer configuration; not whole project';
   records.push(row('coverage','analyzers',json({count:integer(report.analyzerCount,1),configuration:text(report.configuration)})));
   for(const d of arr(report.diagnostics))records.push(row('diagnostic',json([text(d.id,128),integer(d.line),text(d.severity,128)]),text(d.message,4096)));
 }else if(engine==='zap'){
   if(report.engine!=='OWASP ZAP'||report.inputSha256!==input)throw Error('ZAP input mismatch');
   version=text(report.version,256);scope='Passive scan of recorded HTTP entries only; no live target access';
   records.push(row('coverage','recorded-http-entries',json({count:integer(report.entries)})));
   for(const a of arr(report.alerts))records.push(row('passive-alert',json([text(a.ruleId,128),text(a.risk,128),text(a.confidence,128)]),json({count:integer(a.count,1)})));
 }else if(engine==='omnibor'){
   if(report.archiveSha256!==input||!hex(report.toolSha256)||!/^([a-f0-9]{40})$/.test(report.sourceCommit)||
      !/^[a-f0-9]{40}$/.test(report.artifactGitOid)||!/^[a-f0-9]{40}$/.test(report.omniborDocument))throw Error('OmniBOR artifact mismatch');
   version=report.sourceCommit;scope=text(report.scope,4096);
   records.push(row('provenance',json(['gitoid:blob:sha1',report.artifactGitOid,report.omniborDocument]),json({
     verifiedGraphNodes:integer(report.verifiedGraphNodes,1),verifiedInputEdges:integer(report.verifiedInputEdges,1),toolSha256:report.toolSha256,compiler:text(report.compiler)})));
 }else if(engine==='dependency-track'){
   version=text(report.version,256);scope='Official SBOM import and component readback; no vulnerability-feed/policy parity';
   const all=arr(report.records,1000);
   const match=all.filter(r=>r.bomSha256===input);
   if(match.length<1||match.length>1&&match.length!==all.length)throw Error('Dependency-Track BOM mismatch');
   const ids=new Set();
   for(const r of match){
     if(!hex(r.sha256)||integer(r.componentCount,1)!==match.length)throw Error('Unexpected proof record');
     const name=text(r.name),v=text(r.version),purl=text(r.purl);
     if(!name||!v||!purl)throw Error('Incomplete Dependency-Track component');
     const id=json([purl,name,v,r.sha256]);
     if(ids.has(id))throw Error('Duplicate Dependency-Track component');
     ids.add(id);
     records.push(row('component-candidate',id,'SBOM inventory readback; shipment and product impact not established'));
   }
 }else if(engine==='blint'){
   if(report.engine!=='blint'||report.schema!=='vulnclear-official-engine/1'||report.version!=='4.2.4'||
      report.inputSha256!==input||report.coverage?.executables!==1||report.bom?.bomFormat!=='CycloneDX')throw Error('BLint input mismatch');
   version=text(report.version,256);scope='Official binary metadata, references and cryptographic evidence; no resolved package-version or shipment assertion';
   if(!arr(report.bom.metadata?.tools?.components).some(t=>t.name==='blint'&&t.version===version))throw Error('Unexpected BLint tool metadata');
   const stack=[...arr(report.bom.components).map(c=>[c,false]),[report.bom.metadata.component,true]];
   while(stack.length){
     const [c,root]=stack.pop();if(!c||typeof c!=='object')throw Error('Malformed BLint component');
     const name=text(c.name),v=c.version==null?'':text(c.version),purl=c.purl==null?'':text(c.purl);
     const ref=c['bom-ref']==null?'':text(c['bom-ref']),type=c.type==null?'':text(c.type);
     const kind=root?'artifact':type==='cryptographic-asset'?'crypto-evidence':purl.startsWith('pkg:file/')||purl.startsWith('pkg:nuget/')?'binary-reference':'component-candidate';
     const identity=json([name,v,purl,ref,type]);
     records.push(row(kind,identity,'Official BLint reported identity; no automatic package or version confirmation'));
     for(const x of arr(c.properties??[]))records.push(row('provenance',json([ref,text(x.name)]),text(x.value,4096)));
     for(const y of arr(c.components??[]))stack.push([y,false]);
     if(records.length>50000)throw Error('Too many BLint records');
   }
   for(const e of arr(report.bom.dependencies??[]))for(const to of arr(e.dependsOn??[]))
     records.push(row('dependency-edge',json([text(e.ref),text(to)]),'Official reported edge; runtime resolution unverified'));
 }else if(['clang','clang-static-analyzer','asan','ubsan','llvm-cov'].includes(engine)){
   if(report.engine!==engine||report.schema!=='vulnclear-llvm-native-proof/1'||report.inputSha256!==input||
      !hex(report.outputSha256)||!report.sourceHashes||Object.values(report.sourceHashes).some(h=>!hex(h))||
      Object.keys(report.sourceHashes).length===0)throw Error('LLVM evidence mismatch');
   version=text(report.version,256);scope=text(report.scope,4096);integer(report.exit);
   if(report.exit!==0&&!(['asan','ubsan'].includes(engine)&&report.diagnosticObserved===true))throw Error('Incomplete LLVM execution');
   if(['clang','clang-static-analyzer'].includes(engine)&&report.sourceHashes[report.inputName]!==input)throw Error('Source identity mismatch');
   records.push(row('provenance',json(['llvm-output',text(report.inputName),report.outputSha256]),json({exit:report.exit,sources:report.sourceHashes,configuration:report.configuration})));
   if(engine==='llvm-cov'){
     if(report.exit!==0||!hex(report.profileSha256)||!report.totals?.lines)throw Error('Incomplete coverage');
     records.push(row('coverage',json(['llvm-cov',report.profileSha256]),json(report.totals)));
   }else{
     if(['asan','ubsan'].includes(engine)&&typeof report.diagnosticObserved!=='boolean')throw Error('Invalid runtime status');
     if(report.diagnosticText)records.push(row(['asan','ubsan'].includes(engine)?'runtime-observation':'diagnostic',json([engine,report.outputSha256]),text(report.diagnosticText,16000).slice(0,8192)));
     else records.push(row(['asan','ubsan'].includes(engine)?'runtime-observation':'coverage',json([engine,report.outputSha256]),'No diagnostics observed in selected proof; no defect-absence claim'));
   }
 } else throw Error('Unsupported native adapter');
 return{engine,inputSha256:input,configurationSha256:context.configurationSha256,
   runtimeDigest:context.runtimeDigest,resultSha256:await hash(raw),version,scope,status:'success',records}
}
