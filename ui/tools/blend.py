import os
import struct, collections, sys
class Blend:
    def __init__(s,path):
        d=open(path,'rb').read()
        s.d=d
        if d[:7]!=b'BLENDER': raise Exception('not plain blend: '+repr(d[:8]))
        if d[7:8] in (b'-',b'_'):
            s.ps=8 if d[7:8]==b'-' else 4; s.le=d[8:9]==b'v'; s.ver=int(d[9:12]); pos=12; s.newhdr=False
        else:
            hs=int(d[7:9]); s.ps=8; s.le=True; s.ver=int(d[12:16]); pos=hs; s.newhdr=True
        s.e='<' if s.le else '>'
        s.blocks=[]
        while pos<len(d):
            if s.ps==8:
                code=d[pos:pos+4]; size,ptr,idx,cnt=struct.unpack(s.e+'IQII',d[pos+4:pos+24]); hl=24
            else:
                code=d[pos:pos+4]; size,ptr,idx,cnt=struct.unpack(s.e+'IIII',d[pos+4:pos+20]); hl=20
            s.blocks.append((code.rstrip(b'\0').decode('latin1'),size,ptr,idx,cnt,pos+hl))
            pos+=hl+size
            if code==b'ENDB':break
if __name__=='__main__':
    b=Blend(sys.argv[1]); print('ver',b.ver,'ps',b.ps,'newhdr',b.newhdr,'blocks',len(b.blocks))
    c=collections.Counter(x[0] for x in b.blocks); print(c.most_common(40))

import re
class SDNA:
    def __init__(s,b):
        blk=[x for x in b.blocks if x[0]=='DNA1'][0]; d=b.d; p=blk[5]; p0=p
        assert d[p:p+4]==b'SDNA'; p+=4; assert d[p:p+4]==b'NAME'; p+=4
        n=struct.unpack(b.e+'I',d[p:p+4])[0]; p+=4
        names=[]
        for _ in range(n):
            e=d.index(b'\0',p); names.append(d[p:e].decode()); p=e+1
        p=p0+((p-p0+3)&~3); assert d[p:p+4]==b'TYPE'; p+=4
        n=struct.unpack(b.e+'I',d[p:p+4])[0]; p+=4
        types=[]
        for _ in range(n):
            e=d.index(b'\0',p); types.append(d[p:e].decode()); p=e+1
        p=p0+((p-p0+3)&~3); assert d[p:p+4]==b'TLEN'; p+=4
        tlen=list(struct.unpack(b.e+'%dH'%n,d[p:p+2*n])); p+=2*n
        p=p0+((p-p0+3)&~3); assert d[p:p+4]==b'STRC'; p+=4
        n=struct.unpack(b.e+'I',d[p:p+4])[0]; p+=4
        structs=[]
        for _ in range(n):
            t,nf=struct.unpack(b.e+'HH',d[p:p+4]); p+=4
            f=[]
            for _ in range(nf):
                ti,ni=struct.unpack(b.e+'HH',d[p:p+4]); p+=4; f.append((types[ti],names[ni]))
            structs.append((types[t],f))
        s.types=types; s.tlen=dict(zip(types,tlen)); s.structs=structs; s.byname={t:f for t,f in structs}
        s.ps=b.ps
        s.layout={}
    def size(s,t,name):
        if '*' in name.split('[')[0] or name.startswith('(*'):
            base=s.ps
        else: base=s.tlen[t]
        m=re.findall(r'\[(\d+)\]',name); k=1
        for x in m:k*=int(x)
        return base*k
    def fields(s,sn):
        if sn in s.layout:return s.layout[sn]
        off=0;out={}
        for t,name in s.byname[sn]:
            sz=s.size(t,name)
            clean=re.sub(r'\[.*','',name).lstrip('*(').rstrip(')')
            out[clean]=(off,t,name,sz); off+=sz
        s.layout[sn]=out;return out

class File:
    def __init__(s,path):
        raw=open(path,'rb').read()
        if raw[:4]==b'(\xb5/\xfd':
            import zstandard,io
            raw=zstandard.ZstdDecompressor().stream_reader(io.BytesIO(raw)).read()
            open(os.path.join(__import__('tempfile').gettempdir(),'_decomp.blend'),'wb').write(raw)
        import tempfile,os
        s.b=_B(raw); s.s=SDNA(s.b); b=s.b
        s.ptr={}
        for i,bl in enumerate(b.blocks):
            if bl[2]: s.ptr[bl[2]]=i
        s.cache={}
    def off(s,i):return s.b.blocks[i][5]
    def read(s,off,sn,deep=1):
        F=s.s.fields(sn);d=s.b.d;e=s.b.e;out={}
        for k,(o,t,name,sz) in F.items():
            a=off+o;base=name.split('[')[0]
            if base.startswith('*') or base.startswith('(*'):
                if '[' in name:
                    n=sz//s.b.ps; out[k]=list(struct.unpack(e+'%dQ'%n,d[a:a+sz]))
                else: out[k]=struct.unpack(e+'Q',d[a:a+8])[0]
                continue
            arr=re.findall(r'\[(\d+)\]',name); cnt=1
            for x in arr:cnt*=int(x)
            fmt={'char':'b','uchar':'B','short':'h','ushort':'H','int':'i','uint':'I','float':'f','double':'d','int64_t':'q','uint64_t':'Q','int8_t':'b','uint8_t':'B','int16_t':'h','uint16_t':'H'}.get(t)
            if fmt:
                if t=='char' and arr:
                    out[k]=d[a:a+sz].split(b'\0')[0].decode('latin1')
                else:
                    v=struct.unpack(e+'%d%s'%(cnt,fmt),d[a:a+struct.calcsize(fmt)*cnt])
                    out[k]=v[0] if cnt==1 else list(v)
            elif deep>0 and t in s.s.byname and t not in ('ID',):
                if cnt==1: out[k]=s.read(a,t,deep-1)
            elif deep>0 and t=='ID': out[k]=s.read(a,'ID',0)
        return out
    def name(s,ptr):
        if not ptr or ptr not in s.ptr:return None
        o=s.off(s.ptr[ptr]);return s.s.layout.get('ID') and None
class _B(Blend):
    def __init__(s,raw):
        s.d=raw;d=raw
        s.ps=8;s.le=True;s.e='<';s.newhdr=False;s.ver=int(d[9:12]);pos=12
        s.blocks=[]
        while pos<len(d):
            code=d[pos:pos+4];size,ptr,idx,cnt=struct.unpack('<IQII',d[pos+4:pos+24])
            s.blocks.append((code.rstrip(b'\0').decode('latin1'),size,ptr,idx,cnt,pos+24));pos+=24+size
            if code==b'ENDB':break
