import struct

payload = (b"\x00" * 6 + struct.pack(">H", 1) + b"\x00" * 16
           + struct.pack(">HH", 640, 480) + struct.pack(">II", 0x480000, 0x480000)
           + struct.pack(">I", 0) + struct.pack(">I", 1)
           + b"segments\x00".ljust(32, b"\x00") + struct.pack(">HH", 0x18, 0xFFFF)
           + struct.pack(">I", 37) + b"avcC" + b"\x01" * 29)
buf = struct.pack(">I", len(payload) + 8) + b"avc1" + payload
print("fixed after header:", len(payload) - 8 - 37)
print("child@86 size:", struct.unpack_from(">I", buf, 86)[0],
      "type:", buf[90:94])
print("w,h @32:", struct.unpack_from(">HH", buf, 32))
