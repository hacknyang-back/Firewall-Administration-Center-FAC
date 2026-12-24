// Runs the ruleset viewer's canonLines + lineDiff from frontend/js/pages/tools.js on two files (used by test_audit_fixes.py).
import { readFileSync } from 'fs';
const src = readFileSync('frontend/js/pages/tools.js', 'utf8');
const pick = (re) => src.match(re)[0].replace('export ', '');
const code = [pick(/const norm = [\s\S]+?;\n/), pick(/const isNoise = [^\n]+/), pick(/export function canonLines[\s\S]*?\n}\n/), pick(/export function lineDiff[\s\S]*?\n}\n/)].join('\n');
const f = new Function('A', 'B', code + `return lineDiff(canonLines(A), canonLines(B)).filter((x) => x[0] !== ' ');`);
const [k, c] = process.argv.slice(2).map((p) => readFileSync(p, 'utf8'));
const d = f(k, c); for (const [s, l] of d) console.log(s, l); console.log('differences:', d.length);
