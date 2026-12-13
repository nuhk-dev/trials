export function mkRtp(
  seq: number,
  ts: number,
  marker: boolean,
  payload: Buffer,
  pt = 96,
  ssrc = 0x1234,
): Buffer {
  const buf = Buffer.alloc(12 + payload.length);
  buf[0] = 0x80;
  buf[1] = (marker ? 0x80 : 0) | (pt & 0x7f);
  buf.writeUInt16BE(seq, 2);
  buf.writeUInt32BE(ts, 4);
  buf.writeUInt32BE(ssrc, 8);
  payload.copy(buf, 12);
  return buf;
}

export function stapA(nals: Buffer[]): Buffer {
  const parts: Buffer[] = [Buffer.from([0x78])];
  for (const n of nals) {
    const hdr = Buffer.alloc(2);
    hdr.writeUInt16BE(n.length, 0);
    parts.push(hdr, n);
  }
  return Buffer.concat(parts);
}

export function fuaStart(nalType: number, data: Buffer): Buffer {
  return Buffer.concat([Buffer.from([0x7c, 0x80 | nalType]), data]);
}

export function fuaEnd(nalType: number, data: Buffer): Buffer {
  return Buffer.concat([Buffer.from([0x7c, 0x40 | nalType]), data]);
}

export function interleaved(channel: number, packet: Buffer): Buffer {
  const hdr = Buffer.alloc(4);
  hdr[0] = 0x24;
  hdr[1] = channel;
  hdr.writeUInt16BE(packet.length, 2);
  return Buffer.concat([hdr, packet]);
}
