// Incremental SHA-256 (FIPS 180-4). Bounded caller-controlled Blob slices, no storage/network.
// Only browser original-file binding; not a signature or native-run attestation.
const K=Uint32Array.from([
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2])
const r=(x,n)=>(x>>>n)|(x<<(32-n))
export async function streamSha256(file,max=320*1024*1024){
 if(!file||!Number.isSafeInteger(file.size)||file.size<0||file.size>max||typeof file.slice!=='function')throw RangeError('Streaming input bound')
 const H=Uint32Array.from([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19])
 const W=new Uint32Array(64),rest=new Uint8Array(64);let used=0
 function block(b,off){
  for(let i=0;i<16;i++){let p=off+4*i;W[i]=(b[p]<<24)|(b[p+1]<<16)|(b[p+2]<<8)|b[p+3]}
  for(let i=16;i<64;i++){const x=W[i-15],y=W[i-2];W[i]=(W[i-16]+(r(x,7)^r(x,18)^(x>>>3))+W[i-7]+(r(y,17)^r(y,19)^(y>>>10)))>>>0}
  let [a,b0,c,d,e,f,g,h]=H
  for(let i=0;i<64;i++){const t1=(h+(r(e,6)^r(e,11)^r(e,25))+((e&f)^((~e)&g))+K[i]+W[i])>>>0;const t2=((r(a,2)^r(a,13)^r(a,22))+((a&b0)^(a&c)^(b0&c)))>>>0;h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b0;b0=a;a=(t1+t2)>>>0}
  H[0]=(H[0]+a)>>>0;H[1]=(H[1]+b0)>>>0;H[2]=(H[2]+c)>>>0;H[3]=(H[3]+d)>>>0;H[4]=(H[4]+e)>>>0;H[5]=(H[5]+f)>>>0;H[6]=(H[6]+g)>>>0;H[7]=(H[7]+h)>>>0
 }
 for(let pos=0;pos<file.size;){
  const end=Math.min(file.size,pos+1024*1024),data=new Uint8Array(await file.slice(pos,end).arrayBuffer())
  if(data.length!==end-pos)throw Error('Original slice size mismatch')
  let j=0
  if(used){const n=Math.min(64-used,data.length);rest.set(data.subarray(0,n),used);used+=n;j=n;if(used===64){block(rest,0);used=0}}
  while(j+64<=data.length){block(data,j);j+=64}
  if(j<data.length){rest.set(data.subarray(j),0);used=data.length-j}
  pos=end
 }
 rest[used++]=0x80
 if(used>56){rest.fill(0,used);block(rest,0);used=0}
 rest.fill(0,used,56)
 const bits=file.size*8,view=new DataView(rest.buffer);view.setUint32(56,Math.floor(bits/4294967296));view.setUint32(60,bits>>>0);block(rest,0)
 return Array.from(H,x=>x.toString(16).padStart(8,'0')).join('')
}
