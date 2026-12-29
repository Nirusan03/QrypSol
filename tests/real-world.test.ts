// False alarms from scans of popular open source projects. docs/BENCHMARKS.md has the numbers.
// Each case has a similar one next to it that has to be reported.
import { describe, expect, it } from 'vitest';
import { hits } from './helpers.js';

describe('web patterns', () => {
  it('knows a Python method called eval from a call (Django)', () => {
    expect(hits('smartif.py', 'class Operator:\n    def eval(self, context):\n        return self.first.eval(context)\n')).toEqual([]);
    expect(hits('smartif.py', 'def run(code):\n    return eval(code)\n')).toEqual(['web/eval@2']);
  });

  it('knows a test of the CORS header from code that sets it (NestJS)', () => {
    expect(hits('cors.spec.ts', "request(server).get('/').expect('access-control-allow-origin', '*');\n")).toEqual([]);
    expect(hits('cors.spec.ts', "expect(res.setHeader).toHaveBeenCalledWith('Access-Control-Allow-Origin', '*');\n")).toEqual([]);
    expect(hits('server.ts', "res.setHeader('Access-Control-Allow-Origin', '*');\n")).toEqual(['web/cors-wildcard@1']);
    expect(hits('server.ts', "res.header('Access-Control-Allow-Origin', '*');\n")).toEqual(['web/cors-wildcard@1']);
  });

  it('knows a response that was pasted from curl from a setting (GitHub CLI)', () => {
    expect(hits('prompts.yml', 'input: |\n  < HTTP/2.0 200 OK\n  < Access-Control-Allow-Origin: *\n')).toEqual([]);
    expect(hits('prompts.yml', 'input: "200 OK\\r\\n< Access-Control-Allow-Origin: *\\r\\n"\n')).toEqual([]);
    expect(hits('headers.yml', 'headers:\n  Access-Control-Allow-Origin: "*"\n')).toEqual(['web/cors-wildcard@2']);
  });
});
