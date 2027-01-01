// No runner, API, storage, network access or paid operation in this module.
// Future commercial execution requires separate server-side authorization,
// isolated runner provisioning, billing limits and independent validation.
import {OFFICIAL_ENGINES,unionOfficialEngineEvidence} from './official-engine-union.mjs'
import {streamSha256} from './stream-sha256.mjs'
import {nativeReceipt,sha256} from './official-native-receipts.mjs'
export const OFFICIAL_ENGINE_POLICY=Object.freeze({
 cloudExecutionEnabled:false, ownerFundedExecution:false, additionalBudgetUSD:0,
 activation:'separate-authorized-commercial-provisioning-required'
})
export const BUNDLE_SCHEMA='vulnclear-official-engine-report-bundle/1'
export const MAX_BUNDLE_BYTES=8*1024*1024
export const MAX_ORIGINAL_BYTES=32*1024*1024
export const MAX_ELF_ORIGINAL_BYTES=320*1024*1024
export const MAX_ACCUMULATED_RECEIPTS=256
export const MAX_ORIGINALS=32
const validHex=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s)
export async function readOfficialBundle(raw,originals){
 if(typeof raw!=='string'||new TextEncoder().encode(raw).byteLength>MAX_BUNDLE_BYTES||
    !Array.isArray(originals)||!originals.length||originals.length>MAX_ORIGINALS||
    originals.some(x=>!x||!Number.isSafeInteger(x.size)||x.size<0||typeof x.arrayBuffer!=='function'||x.size>MAX_ELF_ORIGINAL_BYTES)||
    originals.reduce((n,x)=>n+x.size,0)>MAX_ELF_ORIGINAL_BYTES||originals.filter(x=>x.size<=MAX_ORIGINAL_BYTES).reduce((n,x)=>n+x.size,0)>MAX_ORIGINAL_BYTES)throw new RangeError('Input size or file count limit')
 const bundle=JSON.parse(raw)
 if(bundle?.schema!==BUNDLE_SCHEMA||!Array.isArray(bundle.entries)||!bundle.entries.length||bundle.entries.length>64)
   throw new Error('Unsupported official report bundle')
 const hashes=new Set(),bomOriginals=new Map()
 for(const file of originals){
   if(file.size>MAX_ORIGINAL_BYTES){
     if(typeof file.slice!=='function')throw new Error('Large ELF requires bounded slices')
     const head=new Uint8Array(await file.slice(0,64).arrayBuffer())
     if(head.length!==64||head[0]!==0x7f||head[1]!==69||head[2]!==76||head[3]!==70||![1,2].includes(head[4])||![1,2].includes(head[5])||head[6]!==1)throw new Error('Large original must be ELF')
     const digest=await streamSha256(file,MAX_ELF_ORIGINAL_BYTES)
     const entries=bundle.entries.filter(e=>e?.inputSha256===digest)
     if(!entries.length||entries.some(e=>e.engine!=='blint'))throw new Error('Large ELF must match BLint only')
     hashes.add(digest)
   }else{
     const bytes=await file.arrayBuffer()
     if(bytes.byteLength!==file.size)throw new Error('Original file size mismatch')
     const digest=await sha256(bytes);hashes.add(digest)
     if(bundle.entries.some(e=>e?.engine==='dependency-track'&&e.inputSha256===digest))bomOriginals.set(digest,bytes)
   }
 }
 const receipts=[]
 let count=0
 for(const entry of bundle.entries){
   if(!entry||!OFFICIAL_ENGINES.includes(entry.engine)||!validHex(entry.inputSha256)||
      !hashes.has(entry.inputSha256)||!validHex(entry.configurationSha256)||!validHex(entry.runtimeDigest)||
      typeof entry.raw!=='string')throw new Error('Report does not match a selected original')
   const receipt=await nativeReceipt(entry.engine,entry.raw,entry)
   if(entry.engine==='dependency-track'&&receipt.records.length>1){
     const bytes=bomOriginals.get(entry.inputSha256);
     if(!bytes||bytes.byteLength>MAX_BUNDLE_BYTES)throw Error('Missing bounded original BOM');
     const original=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
     if(original.bomFormat!=='CycloneDX'||!Array.isArray(original.components)||original.components.length!==receipt.records.length)throw Error('Dependency-Track component count mismatch');
     const expected=new Set();
     for(const c of original.components){
       const hashes=Array.isArray(c.hashes)?c.hashes.filter(h=>h?.alg==='SHA-256'):[];
       if(hashes.length!==1||!validHex(hashes[0].content)||![c.purl,c.name,c.version].every(x=>typeof x==='string'&&x.length))throw Error('Incomplete original BOM component');
       const identity=JSON.stringify([c.purl,c.name,c.version,hashes[0].content]);
       if(expected.has(identity))throw Error('Duplicate original BOM component');
       expected.add(identity);
     }
     if(receipt.records.some(r=>!expected.has(r.identity)))throw Error('Dependency-Track original component identity mismatch');
   }
   count+=receipt.records.length
   if(count>16000)throw new RangeError('Normalized record limit')
   receipts.push(receipt)
 }
 // Validate duplicates, field bounds and all receipts before returning anything.
 combineImportedOfficialEvidence([],receipts)
 return receipts
}
export function mergeImportedReceipts(existing,added){
 const next=new Map()
 for(const r of [...existing,...added]){
   const k=JSON.stringify([r.engine,r.inputSha256,r.configurationSha256])
   const prior=next.get(k)
   if(prior){if(JSON.stringify(prior)!==JSON.stringify(r))throw new Error('Conflicting report for input and configuration');continue}
   next.set(k,r)
 }
 const receipts=[...next.values()]
 if(receipts.length>MAX_ACCUMULATED_RECEIPTS||receipts.reduce((n,r)=>n+r.records.length,0)>16000)throw new RangeError('Accumulated report limit')
 combineImportedOfficialEvidence([],receipts)
 return receipts
}
export function combineImportedOfficialEvidence(localRows,receipts){
 const union=unionOfficialEngineEvidence(localRows,receipts.map(r=>({engine:r.engine,inputSha256:r.inputSha256,configurationSha256:r.configurationSha256,applicable:true})),receipts)
 const {coverageComplete,...result}=union
 // An imported file cannot attest a running official engine. "Success" means
 // format and selected input binding accepted, never a verified native run.
 const imported=r=>({...r,status:r.status==='success'?'imported_unverified':r.status})
 return {...result,engines:result.engines.map(imported),officialEvidence:result.officialEvidence.map(r=>({...r,provenance:r.provenance.map(imported)})),
   authenticity:'unverified-user-provided-report',scope:'byte-matched original files; imported evidence only',
   allElevenReportsImported:OFFICIAL_ENGINES.slice(0,11).every(e=>receipts.some(r=>r.engine===e)),
   executionPolicy:OFFICIAL_ENGINE_POLICY}
}
