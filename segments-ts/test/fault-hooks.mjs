// Loader hook: redirect `node:fs/promises` to the fault simulator, but only
// for app.ts, and only when FAULT_PREFIX/FAULT_CTL are set.
const on = process.env.FAULT_PREFIX && process.env.FAULT_CTL;

export function resolve(specifier, context, next) {
  if (on && specifier === 'node:fs/promises' && context.parentURL && context.parentURL.endsWith('/app.ts')) {
    return next(new URL('./fault-fs.mjs', import.meta.url).href, context);
  }
  return next(specifier, context);
}
