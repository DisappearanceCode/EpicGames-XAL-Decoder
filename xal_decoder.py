#!/usr/bin/env python3
# DST Studio | XAL Decoder v1.0
import json, zlib, struct, sys
from base64 import b64decode

K = bytes([250,24,178,239,37,218,190,37,66,254,138,226,1,56,179,96,214,91,4,69,70,23,178,12,218,8,37,101,16,235,149,194])
QR = [(0,4,8,12),(1,5,9,13),(2,6,10,14),(3,7,11,15),(0,5,10,15),(1,6,11,12),(2,7,8,13),(3,4,9,14)]

def decrypt(raw):
    nonce, ct = struct.unpack('<3I', raw[:12]), raw[16:]
    out = bytearray()
    for blk in range(0, len(ct), 64):
        s = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, *struct.unpack('<8I', K), blk//64, *nonce]
        w = s[:]
        for _ in range(10):
            for a,b,c,d in QR:
                w[a]=(w[a]+w[b])&0xFFFFFFFF; w[d]^=w[a]; w[d]=(w[d]<<16|w[d]>>16)&0xFFFFFFFF
                w[c]=(w[c]+w[d])&0xFFFFFFFF; w[b]^=w[c]; w[b]=(w[b]<<12|w[b]>>20)&0xFFFFFFFF
                w[a]=(w[a]+w[b])&0xFFFFFFFF; w[d]^=w[a]; w[d]=(w[d]<<8|w[d]>>24)&0xFFFFFFFF
                w[c]=(w[c]+w[d])&0xFFFFFFFF; w[b]^=w[c]; w[b]=(w[b]<<7|w[b]>>25)&0xFFFFFFFF
        ks = b''.join(struct.pack('<I',(w[i]+s[i])&0xFFFFFFFF) for i in range(16))
        out.extend(x^ks[j] for j,x in enumerate(ct[blk:blk+64]))
    return bytes(out)

def parse(d, r={}):
    p = 0
    while p+8 <= len(d):
        h, n = struct.unpack_from('<II', d, p); p += 8
        if n == 0 or p+n > len(d): break
        c = d[p:p+n]; p += n
        try: c = zlib.decompress(c) if c[0]==0x78 else c
        except: pass
        try: r[hex(h)] = json.loads(c)
        except: parse(c, r) if len(c)>8 else r.update({hex(h): c.decode('utf-8','replace')})
    return r

if __name__ == '__main__':
    print('\nDST Studio | XAL Decoder')
    print(json.dumps(parse(decrypt(b64decode(json.load(open(sys.argv[1] if len(sys.argv)>1 else 'req.json'))['xal']))), indent=2, ensure_ascii=False))
