// Evidence-only OR union. Imported receipts are not attestations. A matching
// digest establishes byte binding, not authenticity. No product disposition.
export const OFFICIAL_ENGINES = Object.freeze([
  'blint','nuget','clang','omnibor','dependency-track','clang-static-analyzer',
  'roslyn','llvm-cov','asan','ubsan','zap','syft','trivy'
]);
const ids = new Set(OFFICIAL_ENGINES);
const hex = s => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s);
const bounded = (s,max) => typeof s === 'string' && s.length > 0 && s.length <= max && !/[\x00-\x1f\x7f]/.test(s);
const states = new Set(['success','partial','failed','not_applicable']);
const recordKinds = new Set(['component-candidate','dependency-edge','artifact','diagnostic','coverage','runtime-observation','passive-alert','provenance','crypto-evidence','binary-reference','vulnerability-candidate']);
const jobKey = x => JSON.stringify([x.engine,x.inputSha256,x.configurationSha256]);
const exactKey = x => JSON.stringify([x.kind,x.inputSha256,(['syft','trivy'].includes(x.engine)&&x.kind==='component-candidate')?'archive-sca':x.configurationSha256,x.identity,x.observation]);
function verifyBinding(x) {
  if (!x || !ids.has(x.engine) || !hex(x.inputSha256) || !hex(x.configurationSha256))
    throw new Error('Invalid engine or input/configuration binding');
}
function verifyRecord(r) {
  if (!r || !recordKinds.has(r.kind) || !bounded(r.identity,4096) ||
      !bounded(r.observation,8192)) throw new Error('Invalid normalized evidence');
  // Do not project arbitrary fields from official/untrusted tool outputs to product
  // decisions. In particular, evidence records cannot assert SBOM/VEX/CVE disposition.
  if (Object.keys(r).some(k => !['kind','identity','observation'].includes(k)))
    throw new Error('Unexpected normalized evidence field');
}
export function unionOfficialEngineEvidence(localRows, plannedJobs, receipts) {
  if (!Array.isArray(localRows) || !Array.isArray(plannedJobs) || !Array.isArray(receipts) ||
      plannedJobs.length > 1024 || receipts.length > 1024) throw new Error('Invalid union input');
  const jobs = new Map(), received = new Map();
  for (const x of plannedJobs) {
    verifyBinding(x);
    if (typeof x.applicable !== 'boolean' || jobs.has(jobKey(x))) throw new Error('Invalid or duplicate planned job');
    jobs.set(jobKey(x),x);
  }
  for (const r of receipts) {
    verifyBinding(r);
    const k = jobKey(r), plan = jobs.get(k);
    if (!plan || received.has(k) || !states.has(r.status) || !bounded(r.version,256) ||
        !hex(r.runtimeDigest) || !hex(r.resultSha256) || !Array.isArray(r.records) ||
        r.records.length > 50000 || !bounded(r.scope,4096)) throw new Error('Invalid or unexpected runner receipt');
    if (plan.applicable !== (r.status !== 'not_applicable') ||
        (['failed','not_applicable'].includes(r.status) && r.records.length))
      throw new Error('Invalid applicability or status');
    for (const row of r.records) verifyRecord(row);
    received.set(k,r);
  }
  const groups = new Map(), status = [];
  for (const engine of OFFICIAL_ENGINES) {
    const relevant = [...jobs.entries()].filter(([,p]) => p.engine === engine);
    if (!relevant.length) status.push({engine,status:'not_planned'});
    else for (const [k,p] of relevant) {
      const r=received.get(k);
      const header={engine,inputSha256:p.inputSha256,configurationSha256:p.configurationSha256};
      if (!r) {status.push({...header,status:p.applicable?'not_run':'not_applicable'});continue;}
      const provenance={...header,version:r.version,runtimeDigest:r.runtimeDigest,resultSha256:r.resultSha256,scope:r.scope,status:r.status};
      status.push(provenance);
      for (const row of r.records) {
        const observation={...header,...row};
        const key=exactKey(observation);
        const g=groups.get(key)??{kind:row.kind,inputSha256:p.inputSha256,configurationSha256:p.configurationSha256,identity:row.identity,observation:row.observation,provenance:[]};
        if (!g.provenance.some(x=>x.engine===engine&&x.resultSha256===r.resultSha256)) g.provenance.push(provenance);
        groups.set(key,g);
        if (groups.size>100000) throw new RangeError('Evidence union record limit');
      }
    }
  }
  const coverageComplete=status.every(x=>x.status==='success'||x.status==='not_applicable');
  // Never certify absence or presence from a union or count. Heterogeneous engines
  // may give distinct version candidates for the same artifact; retain both.
  return {schema:'vulnclear-official-evidence-union/1',localRows:[...localRows],
    officialEvidence:[...groups.values()],engines:status,coverageComplete,
    productDisposition:'unchanged',claim:'evidence only; no automatic component version, CVE or VEX confirmation'};
}
