// Strict JSON parsing. decodeUtf8 rejects malformed UTF-8 (and keeps a BOM so
// the parser rejects it). Objects become Maps and duplicate names are rejected
// at every depth, so a name can never be silently overridden.

export function decodeUtf8(buf: Buffer): string {
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(buf);
}

export function parseJson(text: string): any {
  let i = 0;
  const n = text.length;

  function fail(): never {
    throw new Error('invalid json');
  }

  function skipWs(): void {
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i++;
      else break;
    }
  }

  function parseValue(): any {
    skipWs();
    if (i >= n) fail();
    const c = text.charCodeAt(i);
    if (c === 0x7b) return parseObject();
    if (c === 0x5b) return parseArray();
    if (c === 0x22) return parseString();
    if (c === 0x74) { expectWord('true'); return true; }
    if (c === 0x66) { expectWord('false'); return false; }
    if (c === 0x6e) { expectWord('null'); return null; }
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) return parseNumber();
    return fail();
  }

  function expectWord(w: string): void {
    if (text.slice(i, i + w.length) !== w) fail();
    i += w.length;
  }

  function parseObject(): Map<string, any> {
    i++;
    const obj = new Map<string, any>();
    skipWs();
    if (text.charCodeAt(i) === 0x7d) { i++; return obj; }
    for (;;) {
      skipWs();
      if (text.charCodeAt(i) !== 0x22) fail();
      const key = parseString();
      if (obj.has(key)) fail();
      skipWs();
      if (text.charCodeAt(i) !== 0x3a) fail();
      i++;
      obj.set(key, parseValue());
      skipWs();
      const c = text.charCodeAt(i);
      if (c === 0x2c) { i++; continue; }
      if (c === 0x7d) { i++; return obj; }
      fail();
    }
  }

  function parseArray(): any[] {
    i++;
    const arr: any[] = [];
    skipWs();
    if (text.charCodeAt(i) === 0x5d) { i++; return arr; }
    for (;;) {
      arr.push(parseValue());
      skipWs();
      const c = text.charCodeAt(i);
      if (c === 0x2c) { i++; continue; }
      if (c === 0x5d) { i++; return arr; }
      fail();
    }
  }

  function parseString(): string {
    i++;
    let out = '';
    let start = i;
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x22) {
        out += text.slice(start, i);
        i++;
        return out;
      }
      if (c < 0x20) fail();
      if (c === 0x5c) {
        out += text.slice(start, i);
        i++;
        if (i >= n) fail();
        const e = text.charCodeAt(i);
        if (e === 0x22) out += String.fromCharCode(0x22);
        else if (e === 0x5c) out += String.fromCharCode(0x5c);
        else if (e === 0x2f) out += String.fromCharCode(0x2f);
        else if (e === 0x62) out += String.fromCharCode(0x08);
        else if (e === 0x66) out += String.fromCharCode(0x0c);
        else if (e === 0x6e) out += String.fromCharCode(0x0a);
        else if (e === 0x72) out += String.fromCharCode(0x0d);
        else if (e === 0x74) out += String.fromCharCode(0x09);
        else if (e === 0x75) {
          if (i + 4 >= n) fail();
          const hex = text.slice(i + 1, i + 5);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail();
          out += String.fromCharCode(parseInt(hex, 16));
          i += 4;
        } else fail();
        i++;
        start = i;
      } else {
        i++;
      }
    }
    return fail();
  }

  function parseNumber(): number {
    const re = /^-?(?:0|[1-9][0-9]*)(?:[.][0-9]+)?(?:[eE][+-]?[0-9]+)?/;
    const m = re.exec(text.slice(i));
    if (m === null) fail();
    const tok = m[0];
    i += tok.length;
    return Number(tok);
  }

  const value = parseValue();
  skipWs();
  if (i !== n) fail();
  return value;
}
