"""Offline port of app.ts mp4 builders, to reproduce the hidden checker's
file check on files my writer would produce."""
import struct, os, sys

def u32(v): return struct.pack('>I', v & 0xFFFFFFFF)
def u16(v): return struct.pack('>H', v & 0xFFFF)
def vf(version, flags): return bytes([version]) + struct.pack('>I', flags)[1:]

def mkbox(t, payload):
    return u32(len(payload) + 8) + t.encode('latin1') + payload

def build_ftyp():
    return mkbox('ftyp', b'isom' + u32(0x200) + b'isom' + b'iso2' + b'avc1' + b'mp41')

def build_avcc(sps, pps):
    return bytes([1, sps[1], sps[2], sps[3], 0xFF, 0xE1]) + u16(len(sps)) + sps + bytes([1]) + u16(len(pps)) + pps

MATRIX = [0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000]

def build_moov(width, height, sps, pps):
    avc1 = mkbox('avc1',
        bytes(6) + u16(1) + u16(0) + u16(0) + bytes(12) +
        u16(width) + u16(height) + u32(0x00480000) + u32(0x00480000) +
        u32(0) + u32(1) + bytes(32) + u16(0x0018) + u16(0xFFFF) +
        mkbox('avcC', build_avcc(sps, pps)))
    stbl = mkbox('stbl',
        mkbox('stsd', vf(0,0) + u32(1) + avc1) +
        mkbox('stts', vf(0,0) + u32(0)) +
        mkbox('stsc', vf(0,0) + u32(0)) +
        mkbox('stsz', vf(0,0) + u32(0) + u32(0)) +
        mkbox('stco', vf(0,0) + u32(0)))
    minf = mkbox('minf',
        mkbox('vmhd', vf(0,1) + bytes(8)) +
        mkbox('dinf', mkbox('dref', vf(0,0) + u32(1) + mkbox('url ', vf(0,1)))) +
        stbl)
    mdia = mkbox('mdia',
        mkbox('mdhd', vf(0,0) + u32(0) + u32(0) + u32(90000) + u32(0) + u16(0x55C4) + u16(0)) +
        mkbox('hdlr', vf(0,0) + u32(0) + b'vide' + bytes(12) + b'VideoHandler\x00') +
        minf)
    tkhd = mkbox('tkhd',
        vf(0,3) + u32(0) + u32(0) + u32(1) + u32(0) + u32(0) +
        u32(0) + u32(0) + u16(0) + u16(0) + u16(0) + u16(0) +
        b''.join(u32(m) for m in MATRIX) + u32((width << 16) & 0xFFFFFFFF) + u32((height << 16) & 0xFFFFFFFF))
    trak = mkbox('trak', tkhd + mdia)
    mvhd = mkbox('mvhd',
        vf(0,0) + u32(0) + u32(0) + u32(1000) + u32(0) + u32(0x00010000) +
        u16(0x0100) + u16(0) + u32(0) + u32(0) +
        b''.join(u32(m) for m in MATRIX) + bytes(24) + u32(2))
    trex = mkbox('trex', vf(0,0) + u32(0) + u32(1) + u32(1) + u32(0) + u32(0) + u32(0))
    return mkbox('moov', mvhd + trak + mkbox('mvex', trex))

KEY_FLAGS = 0x02000000
NONKEY_FLAGS = 0x09000000
MOOF_SIZE = 96
SAMPLE0_DUR_OFF = 84

def build_moof(seq, baseDecodeTime, duration, size, key):
    mfhd = mkbox('mfhd', vf(0,0) + u32(seq))
    tfhd = mkbox('tfhd', vf(0,0x020000) + u32(1))
    tfdt = mkbox('tfdt', vf(0,0) + u32(baseDecodeTime))
    trun = mkbox('trun', vf(0,0x000701) + u32(1) + u32(MOOF_SIZE + 8) + u32(duration) + u32(size) + u32(KEY_FLAGS if key else NONKEY_FLAGS))
    traf = mkbox('traf', tfhd + tfdt + trun)
    return mkbox('moof', mfhd + traf)

def gen_file(path, width, height, sps, pps, frames):
    """frames: list of (pts, key, data). Mimics SegmentWriter exactly."""
    out = bytearray(build_ftyp() + build_moov(width, height, sps, pps))
    out = bytearray(out)
    first = frames[0][0]
    last_dur_off = -1
    seq = 0
    last_pts = None
    for pts, key, data in frames:
        dur = 3600 if seq == 0 else pts - last_pts
        if last_dur_off >= 0:
            struct.pack_into('>I', out, last_dur_off, (pts - last_pts) & 0xFFFFFFFF)
        moof = build_moof(seq + 1, pts - first, dur, len(data), key)
        frag = moof + mkbox('mdat', data)
        out += frag
        last_dur_off = len(out) - len(frag) + SAMPLE0_DUR_OFF
        seq += 1
        last_pts = pts
    with open(path, 'wb') as f:
        f.write(out)

SPS = bytes([0x67, 0x64, 0x00, 0x1F, 0xAC, 0xD9, 0x40])
PPS = bytes([0x68, 0xEB, 0xE3, 0xCB, 0x22, 0xC0])

if __name__ == '__main__':
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'gen')
    os.makedirs(out, exist_ok=True)
    # scenario: 10 frames, key every 5
    frames = [(i * 3600, i % 5 == 0, bytes([0x65]) + bytes([i % 256]) * 40) for i in range(10)]
    p = os.path.join(out, 'test.mp4')
    gen_file(p, 640, 480, SPS, PPS, frames)
    print('wrote ' + p)
