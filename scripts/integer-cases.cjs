// Build raw decimal tokens before JS can round them.
module.exports = flow => {
  const cases = [];
  const limit = 2n**53n-1n;
  for (const n of [limit-1n,limit,limit+1n,limit+2n,-limit,-limit-1n,-limit-2n,-(2n**63n),2n**63n-1n,2n**64n-1n]) {
    const safe=n>=-limit && n<=limit;
    cases.push(['inspect','sid=fixture-secret; Max-Age='+n,safe]);
    const f = structuredClone(flow);
    f.events[1].evidence.issued.operation=n>0n?'issue':'delete';
    const raw=JSON.stringify(f).replace('"max_age_seconds":900','"max_age_seconds":'+n);
    cases.push(['lifecycle',raw,safe]);
    cases.push(['lifecycle',JSON.stringify(flow).replace('"sequence":5','"sequence":'+n),safe&&n>=0n]);
  }
  return cases;
};
