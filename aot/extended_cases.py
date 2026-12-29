"""Original x86 instructions compared against translated ARM64 iOS code."""
import struct
from bit_cases import run

def mov(reg,value):
    return bytes([0x48,0xb8+reg])+struct.pack('<Q',value&((1<<64)-1))

def cases():
    for op in ('0fc8','490fc9','0faef8','0faee8','0f1801','0f1809','0f1811','0f1819'):
        yield bytes.fromhex(op+' c3'),True
    for prefix,imm,cl in (('','c0','d2'),('66','c1','d3')):
        for ext in (0,1,4,5,7):
            for count in (0,1,2,7,8,9,15,16,17,31,32,33,255):
                init=mov(0,0x76543210cc018185)+mov(1,count)+bytes.fromhex('39c0')
                yield init+bytes.fromhex(prefix+imm)+bytes([0xc0+8*ext,count,0xc3]),True
                yield init+bytes.fromhex(prefix+cl)+bytes([0xc0+8*ext,0xc3]),True
    for op in ('c0ec02','66c12901','c02103','48c13911','c12102','c0fc07'):
        yield bytes.fromhex(op+' c3'),True
    for op in ('a4','66a5','a5','48a5','aa','66ab','ab','48ab'):
        for count in (0,1,4):
            yield mov(1,count)+bytes.fromhex('f3'+op+' c3'),True
        yield bytes.fromhex(op+' c3'),True
    for signed in (False,True):
        for hi,lo,den in ((0,3,2),(0,12,0),(0,0,-1),(-1,-33,-7),(0,1<<63,-1),
                          (1,5,3),(2,5,1),(-1,1<<63,-1),(0,-1,1),(3,-1,-5),(-1,0,3)):
            num=(hi<<64)|(lo&((1<<64)-1))
            if not signed:
                num%=1<<128
                den%=1<<64
            q=abs(num)//abs(den) if den else 0
            if (num<0)!=(den<0):q=-q
            ok=bool(den) and (-(1<<63)<=q<(1<<63) if signed else q<1<<64)
            yield mov(0,lo)+mov(2,hi)+mov(1,den)+bytes.fromhex('48f7'+('f9' if signed else 'f1')+' c3'),ok
    for op in ('0f50','660f50','660fd7','480f50','66480f50','66480fd7','f30fe6'):
        yield bytes.fromhex(op+'c1 c3'),True
    for value in (0.,-0.,1.5,2.5,-1.5,-2.5,65535.25,-2147483648.,2147483648.):
        f=struct.unpack('<I',struct.pack('<f',value))[0]
        d=struct.unpack('<Q',struct.pack('<d',value))[0]
        single=mov(0,f|(f<<32))+bytes.fromhex('66480f6ec8')
        double=mov(0,d)+bytes.fromhex('66480f6ec8')
        for prefix,init in (('f3',single),('f2',double)):
            yield init+bytes.fromhex(prefix+'0f5ac1 c3'),True
            for rex in ('','48'):
                yield init+bytes.fromhex(prefix+rex+'0f2dc1 c3'),bool(rex) or value<2147483648.
        for op in ('660f5b','f30f5b','f20fe6','660fe6'):
            yield (single if op.endswith('5b') else double)+bytes.fromhex(op+'c1 c3'),value<2147483648.
        for op in ('660f5a','f20f5d','f20f5f','f20f51'):
            yield double+bytes.fromhex('0f57c0 '+op+'c1 c3'),op!='f20f51' or value>=0
    for value in (1.,2.,4.,16.,3.,0.125):
        f=struct.unpack('<I',struct.pack('<f',value))[0]
        init=mov(0,f|(f<<32))+bytes.fromhex('66480f6ec8 0f16c9 0f28c1')
        for op in ('0f52','0f53','f30f52','f30f53','0f5e'):
            yield init+bytes.fromhex(op+'c1 c3'),True

if __name__=='__main__':
    run('extended-isa',cases())
