import struct
import sys

sys.path.insert(0, '/home/coder/nuhk-dev/trial-runs/nuhk-wt/segments-py-1-swift-g/segments-py')
from app import build_ftyp, build_moov  # noqa: E402

sps = bytes([0x67, 0x42, 0x00, 0x1F, 0x91])
pps = bytes([0x68, 0xCE, 0x3C, 0x80])
m = build_moov(640, 480, sps, pps)
i = m.find(b'avc1')
j = m.find(b'avcC')
print('avc1 at', i, 'avcC at', j, 'child offset =', j - i)
for off in (80, 82, 84, 86, 88):
    size = struct.unpack_from('>I', m, i + off)[0]
    typ = m[i + off + 4:i + off + 8]
    print(f'read at +{off}: size={size:#x} type={typ!r}')
