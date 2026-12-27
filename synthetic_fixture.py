"""Synthetic 300-stitch test file. No real design or captured data."""
import struct
def make_zhs():
    data=bytearray(140);data[:7]=b'HSING12'
    struct.pack_into('<II',data,15,140,134)
    struct.pack_into('<II',data,7,301,300)
    struct.pack_into('<hhhh',data,28,1,0,0,0)
    struct.pack_into('<hh',data,44,700,500)
    data[101]=1;data[103]=0;struct.pack_into('<I',data,104,300)
    data[134:140]=bytes((1,255,255,255,0,0))
    records=[bytes((2,1,0)) if i%2==0 else bytes((2,0x55,0xaa)) for i in range(300)]+[b'\x80\x00\x00']
    for i in range(0,len(records),84):
        group=b''.join(records[i:i+84]);data.extend(group);data.extend(b'\x10'+struct.pack('<H',sum(group)%65536))
    return bytes(data)

