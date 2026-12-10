// RFC 3986 reference resolution, via the WHATWG URL parser.

export function resolveControl(base: string, control: string): string {
  if (control === '*') return base;
  try {
    return new URL(control, base).href;
  } catch {
    return base;
  }
}
