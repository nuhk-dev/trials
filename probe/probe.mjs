import fs from 'node:fs';
import v8 from 'node:v8';

const s = new fs.Stats();
fs.statSync(process.cwd(), { stats: s });
console.log('size after reuse:', s.size, typeof s.size);

const rssMB = () => Math.round(Number(fs.readFileSync('/proc/self/statm', 'utf8').split(' ')[1]) * 4096 / 1048576);
console.log('rss MB at start:', rssMB(), 'limit before MB:', Math.round(v8.getHeapStatistics().heap_size_limit / 1048576));
v8.setFlagsFromString('--max-old-space-size=96');
console.log('limit after flag MB:', Math.round(v8.getHeapStatistics().heap_size_limit / 1048576));

// simulate churn: many short-lived object scans, like a 60k-file sweep every 250 ms
let acc = 0;
for (let round = 0; round < 400; round++) {
  const arr = [];
  for (let i = 0; i < 60000; i++) arr.push({ a: i, b: i * 2, c: 'file-' + i + '.mp4', d: 'cam1' });
  for (const o of arr) acc += o.a;
}
console.log('rss MB after churn:', rssMB(), 'heap used MB:', Math.round(v8.getHeapStatistics().used_space_size / 1048576), 'limit MB:', Math.round(v8.getHeapStatistics().heap_size_limit / 1048576), 'acc', acc);
