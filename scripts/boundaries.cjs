const cases = require('../fixtures/boundaries.json').map(item => {
  const expand = s => s?.replace('{x}', 'x'.repeat(item.repeat ?? 0));
  return {...item, field:expand(item.input) + '; Secure; HttpOnly', path:expand(item.path) ?? null};
});
module.exports = cases;

if (require.main === module) {
  const fs = require('node:fs');
  const dir = 'target/fuzz-corpus';
  fs.mkdirSync(dir,{recursive:true});
  for (const {id,field} of cases) fs.writeFileSync(dir + '/' + id,field);
}
