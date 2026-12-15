"""Strict fragmented-MP4 checker mirroring the hidden tests' file check."""
import struct, sys, os

def boxes(data, start=0, end=None):
    """Yield (type, offset, size) for top-level boxes in data[start:end]."""
    if end is None: end = len(data)
    i = start
    out = []
    while i + 8 <= end:
        size = struct.unpack_from('>I', data, i)[0]
        typ = bytes(data[i+4:i+8])
        assert size >= 8 and i + size <= end, f"box {typ} size {size}"
        out.append((typ, i, size))
        i += size
    assert i == end, f"trailing bytes at {i} of {end}"
    return out

def child(data, off, size):
    return boxes(data, off + 8, off + size)

def find(data, off, size, typ):
    for (t, o, s) in child(data, off, size):
        if t == typ: return (o, s)
    return None

def check_file(path, width, height, sps, pps):
    data = open(path, 'rb').read()
    top = boxes(data)
    names = [t for (t, _, _) in top]
    assert names[0] == b'ftyp', f"first box {names[0]}"
    assert names[1] == b'moov', f"second box {names[1]}"
    rest = names[2:]
    assert len(rest) % 2 == 0 and all(rest[i] == b'moof' and rest[i+1] == b'mdat' for i in range(0, len(rest), 2)), f"top level {names}"

    # moov
    moff, msize = find(data, 0, top[1][2], 'moov')[0], top[1][2]
    moff = top[1][1]
    trak = find(data, moff, msize, b'trak')
    assert trak, "no trak"
    toff, tsize = trak
    tkhd = find(data, toff, tsize, b'tkhd'); assert tkhd
    mdia = find(data, toff, tsize, b'mdia'); assert mdia
    doff, dsize = mdia
    mdhd = find(data, doff, dsize, b'mdhd'); assert mdhd
    o = mdhd[0] + 8
    version = data[o]
    assert version == 0
    ts = struct.unpack_from('>I', data, o + 12)[0]
    assert ts == 90000, f"timescale {ts}"
    hdlr = find(data, doff, dsize, b'hdlr'); assert hdlr
    assert bytes(data[hdlr[0]+12:hdlr[0]+16]) == b'vide', "handler"
    minf = find(data, doff, dsize, b'minf'); assert minf
    stbl = find(data, minf[0], minf[1], b'stbl'); assert stbl
    stsd = find(data, stbl[0], stbl[1], b'stsd'); assert stsd
    ent = child(data, stsd[0] + 8 + 8, 0)  # entries start after fullbox+count; compute
    # entries: after stsd header (8) + version/flags (4) + count (4)
    eo = stsd[0] + 8 + 4 + 4
    esize = struct.unpack_from('>I', data, eo)[0]
    etype = bytes(data[eo+4:eo+8])
    assert etype == b'avc1', f"sample entry {etype}"
    assert esize == stsd[1] - (eo - stsd[0]), "entry size"
    w = struct.unpack_from('>H', data, eo + 8 + 6 + 2 + 2 + 2 + 12)[0]
    h = struct.unpack_from('>H', data, eo + 8 + 6 + 2 + 2 + 2 + 12 + 2)[0]
    assert (w, h) == (width, height), f"avc1 size {w}x{h}"
    # avcC child of avc1: after fixed 78 bytes
    ac = None
    for (t, o, s) in boxes(data, eo + 8 + 78, eo + esize):
        if t == b'avcC': ac = (o, s)
    assert ac, "no avcC in avc1"
    ao = ac[0] + 8
    assert data[ao] == 1, "avcC version"
    assert (data[ao + 4] & 3) == 3, "nal length size"
    nsps = data[ao + 5] & 0x1F
    assert nsps == 1, f"sps count {nsps}"
    p = ao + 6
    lsps = struct.unpack_from('>H', data, p)[0]; p += 2
    got_sps = bytes(data[p:p+lsps]); p += lsps
    npps = data[p]; p += 1
    assert npps == 1, f"pps count {npps}"
    lpps = struct.unpack_from('>H', data, p)[0]; p += 2
    got_pps = bytes(data[p:p+lpps]); p += lpps
    assert got_sps == sps, "sps mismatch"
    assert got_pps == pps, "pps mismatch"
    assert p == ac[0] + ac[1], "avcC trailing bytes"
    mvex = find(data, moff, msize, b'mvex'); assert mvex
    trex = find(data, mvex[0], mvex[1], b'trex'); assert trex
    assert struct.unpack_from('>I', data, trex[0] + 12)[0] == 1, "trex track"

    # fragments
    seq = 0
    frags = []
    for i in range(2, len(top), 2):
        moof = top[i]; mdat = top[i+1]
        assert moof[0] == b'moof' and mdat[0] == b'mdat'
        seq += 1
        kids = child(data, moof[1], moof[2])
        kt = [t for (t, _, _) in kids]
        assert kt == [b'mfhd', b'traf'], f"moof children {kt}"
        mfhd = kids[0]
        assert struct.unpack_from('>I', data, mfhd[0] + 12)[0] == seq, f"seq {seq}"
        traf = kids[1]
        tk = [t for (t, _, _) in child(data, traf[0], traf[1])]
        assert tk == [b'tfhd', b'tfdt', b'trun'], f"traf children {tk}"
        for (t, o, s) in child(data, traf[0], traf[1]):
            if t == b'tfhd':
                assert struct.unpack_from('>I', data, o + 12)[0] == 1, "tfhd track"
            if t == b'tfdt':
                v = data[o+8]
                tfdt = struct.unpack_from('>Q', data, o+12)[0] if v == 1 else struct.unpack_from('>I', data, o+12)[0]
            if t == b'trun':
                flags = struct.unpack_from('>I', data, o+8)[0] & 0xFFFFFF
                assert flags & 0x800 == 0, "composition offsets"
                count = struct.unpack_from('>I', data, o+12)[0]
                q = o + 16
                dataoff = None
                if flags & 0x1:
                    dataoff = struct.unpack_from('>I', data, q)[0]; q += 4
                assert flags & 0x2, "first-flags present?"
                if flags & 0x4: q += 4
                samples = []
                for k in range(count):
                    dur = size_ = fl = 0
                    if flags & 0x100: dur = struct.unpack_from('>I', data, q)[0]; q += 4
                    if flags & 0x200: size_ = struct.unpack_from('>I', data, q)[0]; q += 4
                    if flags & 0x400: fl = struct.unpack_from('>I', data, q)[0]; q += 4
                    samples.append((dur, size_, fl))
                assert q == o + s
                # mdat holds exactly its samples
                assert mdat[2] - 8 == sum(x[1] for x in samples), "mdat size vs samples"
                frags.append((tfdt, dataoff, moof[1], mdat[1], samples))
    return frags

def check_samples(path, frames, width, height, sps, pps):
    """frames: list of (pts, key, data) that must appear exactly."""
    frags = check_file(path, width, height, sps, pps)
    first_pts = None
    samples = []
    for (tfdt, dataoff, moof_off, mdat_off, samps) in frags:
        if first_pts is None:
            assert tfdt == 0, f"first tfdt {tfdt}"
            first_pts = tfdt
        q = mdat_off + 8
        for (dur, size_, fl) in samps:
            d = bytes(data_cache[path][q:q+size_]); q += size_
            samples.append((dur, fl, d))
        assert q == mdat_off + data_cache[path][struct.unpack_from('>I', data_cache[path], mdat_off)[0]]
    return first_pts, samples

if __name__ == '__main__':
    data_cache = {}
    for p in sys.argv[1:]:
        data_cache[p] = open(p, 'rb').read()
        frags = check_file(p, 640, 480,
            bytes([0x67,0x64,0x00,0x1F,0xAC,0xD9,0x40]),
            bytes([0x68,0xEB,0xE3,0xCB,0x22,0xC0]))
        total = sum(len(f[4]) for f in frags)
        print(f"{p}: OK, {len(frags)} fragments, {total} samples")
