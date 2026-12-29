"""Build the AOT graphics probe from original Win64 calls and original mesh data."""
from pathlib import Path
import math, random, struct
from blocks import compile_body, GRAPHICS

def mesh():
    rng=random.Random(44)
    v=[]; ind=[]
    def point(x,y,c):
        v.extend((x/256-1,1-y/144,*[int(c[k:k+2],16)/255 for k in (0,2,4)],1))
        return len(v)//6-1
    def tri(a,b,c):ind.extend((a,b,c))
    # Non-indexed stars, followed by indexed disk and mountain ridges.
    for _ in range(90):
        x,y=rng.uniform(12,500),rng.uniform(10,184)
        s=rng.uniform(.55,1.8)
        for dx,dy in ((0,-s),(-s,s),(s,s)):point(x+dx,y+dy,'b3def7')
    stars=len(v)//6
    cx,cy,r=310,119,70
    center=point(cx,cy,'fff3b5')
    ring=[]
    for j in range(48):
        angle=math.pi*j/24
        ring.append(point(cx+r*math.cos(angle),cy+r*math.sin(angle),
                          'ff735e' if math.sin(angle)>0 else 'ffc36c'))
    for i in range(48):tri(center,ring[i],ring[(i+1)%48])
    for ridge,light,shade,base in [
        ([(0,155),(68,101),(140,167),(201,123),(296,190),(381,140),(460,90),(512,162)],
         '8368a8','574880','392f65'),
        ([(0,193),(94,151),(189,220),(264,185),(378,218),(458,162),(512,198)],
         '307d99','235677','182b51'),
        ([(0,212),(120,252),(216,226),(328,259),(423,221),(512,203)],
         '1c415a','18324b','0e1a31')]:
        for (x,y),(xx,yy) in zip(ridge,ridge[1:]):
            a=point(x,y,light if y<yy else shade)
            b=point(xx,yy,shade if y<yy else light)
            c=point(x,288,base);d=point(xx,288,base)
            tri(a,b,c);tri(c,b,d)
    # Diamond strip, also drawn as an indexed list with a base vertex.
    for x,y in ((48,30),(44,36),(52,36),(48,42)):
        point(x,y,'82f7ed')
    ind.extend((0,1,2,2,1,3))
    return v,ind,stars

def emit():
    print(Path(__file__).with_name('d3d.h').read_text())
    print(compile_body(bytes.fromhex('ff15fa0f0000c3'),'dx_device',
                       imports={0x2000:('d3d11.dll','D3D11CreateDevice')},graphics=True))
    for slot,fn in GRAPHICS.items():
        # mov rax,[rcx]; call [rax+slot*8]; ret. The target is a known AOT thunk.
        code=bytes.fromhex('488b01ff90')+struct.pack('<I',slot*8)+b'\xc3'
        pc=0x800000+16*slot
        thunk=bytes.fromhex('ff25fa0f0000')
        print(compile_body(code,'dx_'+fn,regions={pc:thunk},targets={0x1003:[pc]},
            imports={pc+0x1000:('internal.com',fn)},graphics=True))
    v,ind,stars=mesh()
    print('static const float sky[]={'+','.join(f'{x:.8f}f' for x in v)+'};')
    print('static const unsigned short elements[]={'+','.join(map(str,ind))+'};')
    print(f'enum {{ STARS={stars} }};')
    print(Path(__file__).with_name('probe.c').read_text())
