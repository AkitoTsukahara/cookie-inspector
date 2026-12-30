const {execFileSync} = require('node:child_process');
const {performance} = require('node:perf_hooks');
const {cases, policy} = require('../fixtures/contract.json');
const bin = 'target/release/cookie-inspector-ide';
for (const count of [1, 100]) {
  const input = JSON.stringify({fields:Array.from({length:count}, (_,i)=>cases[i%cases.length].field), policy});
  const sample = () => {
    const start = performance.now();
    const result = execFileSync(bin, {input, encoding:'utf8', timeout:5000});
    const elapsed = performance.now() - start;
    if (result.includes('fixture-secret') || JSON.parse(result).rows.length !== count) throw Error('unexpected output');
    return elapsed;
  };
  for (let i=0;i<3;i++) sample();
  const times = Array.from({length:30},sample).sort((a,b)=>a-b);
  console.log({count,medianMs:((times[14]+times[15])/2).toFixed(2),p95Ms:times[28].toFixed(2)});
}
