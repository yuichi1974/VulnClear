import vm from 'node:vm'
import fs from 'node:fs'
import assert from 'node:assert/strict'
const html=fs.readFileSync(new URL('./index.html',import.meta.url),'utf8')
const source=html.split('<script>')[1].split('</script>')[0]
const elements=Object.fromEntries(['file','dynamic','run','save','bundle','artifact','out'].map(k=>[k,{disabled:false,checked:false,textContent:'',files:[]}]))
const calls=[]
const fake={files:[{name:'input.c',status:'executed',reports:[{engine:'clang',status:'executed'}]}],notRun:['asan'],bundleForV290:{entries:[{}]},additionalOriginalsBase64:{'hash-input.a':'YQ=='}}
const context={document:{getElementById:k=>elements[k]},fetch:async(path,options)=>{calls.push({path,options});return {ok:true,json:async()=>fake}},setTimeout,Blob,URL,File,TextEncoder}
vm.runInNewContext(source,context)
elements.file.files=[{name:'fixed.vc-input.zip',size:15}]
await elements.run.onclick()
assert.equal(calls[0].path,'/analyze-batch')
assert.equal(calls[0].options.headers['X-VC-Dynamic'],'no')
assert.match(elements.out.textContent,/clang: executed/)
assert.equal(elements.bundle.disabled,false)
assert.equal(elements.artifact.disabled,false)
elements.file.files=[{name:'generic.zip',size:15}]
await elements.run.onclick()
assert.equal(calls[1].path,'/project-preflight')
elements.file.files=[{name:'fixed.vc-input.zip',size:16*1024*1024+1}]
await elements.run.onclick()
assert.equal(calls.length,2)
elements.file.files=[new File(['int main(void){return 0;}'],'x.c'),new File(['public class X {}'],'X.cs')]
await elements.run.onclick()
assert.equal(calls[2].path,'/analyze-batch')
assert.equal(calls[2].options.body.name,'selected.vc-input.zip')
fs.writeFileSync(new URL('./ui-generated-fixture.zip',import.meta.url),new Uint8Array(await calls[2].options.body.arrayBuffer()))
elements.file.files=[new File(['x'],'x.c'),new File(['y'],'X.C')]
await elements.run.onclick()
assert.equal(calls.length,3)
console.log('PASS local UI route, default dynamic off, status, downloads and oversize guards (JS stub; not an actual browser).')
