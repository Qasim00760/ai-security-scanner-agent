import config from '../config.js';
import { localRunner } from './local.js';
import { sandboxRunner } from './sandbox.js';

let override = null;
/** Tests swap in a runner that returns fixed Nuclei output. */
export function setTestRunner(r) {
  override = r;
}
export function runner() {
  return override || (config.scanner.runner === 'sandbox' ? sandboxRunner : localRunner);
}
