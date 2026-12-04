import os, sys; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from nodes import *
import struct
TYPES={0:'float',1:'vector',2:'rgba',3:'shader',4:'bool',6:'int',7:'string',8:'object',10:'geometry'}
def val(sk):
    dp=sk['default_value']
    if not dp or dp not in f.ptr:return None
    o=f.off(f.ptr[dp]);t=sk['type'];d=f.b.d
    if t in (0,1,6): o+=4
    try:
        if t==0:return round(struct.unpack('<f',d[o:o+4])[0],4)
        if t==1:return [round(x,4) for x in struct.unpack('<3f',d[o:o+12])]
        if t==2:return [round(x,4) for x in struct.unpack('<4f',d[o:o+16])]
        if t==4:return bool(d[o])
        if t==6:return struct.unpack('<i',d[o:o+4])[0]
        if t==8:
            p=struct.unpack('<Q',d[o:o+8])[0]
            return 'OBJ:'+f.read(f.off(f.ptr[p]),'ID',0)['name'][2:] if p in f.ptr else None
    except Exception:return None
def graph(name):
    nt=tree(name);N={};S={}
    for o,n in lb(nt['nodes'],'bNode'):
        N[o]=n;n['_ins']=[];n['_outs']=[]
        for so,s in lb(n['inputs'],'bNodeSocket'):
            S[so]=(n['name'],s['name'],'in');n['_ins'].append((s['name'],TYPES.get(s['type'],s['type']),val(s)))
        for so,s in lb(n['outputs'],'bNodeSocket'):
            S[so]=(n['name'],s['name'],'out')
    # pointers in link refer to old addresses of bNode socket blocks map via f.ptr offsets
    return nt,N,S
def pr(name):
    nt,N,S=graph(name)
    # node addresses need old ptr recompute via blocks map offset ptr
    off2ptr={f.off(i):p for p,i in f.ptr.items()}
    ptr2name={off2ptr[o]:N[o]['name'] for o in N if o in off2ptr}
    sock2={off2ptr[o]:v for o,v in S.items() if o in off2ptr}
    for o,n in N.items():
        extra=[(a,v) for a,t,v in n['_ins'] if v is not None]
        print('NODE',n['idname'].replace('GeometryNode','').replace('ShaderNode',''),'|',n['name'],'|c',n['custom1'],n['custom2'],'|',extra)
    print('LINKS')
    for _,l in lb(nt['links'],'bNodeLink'):
        a=sock2.get(l['fromsock']);b=sock2.get(l['tosock'])
        print('  ',a[0] if a else '?',a[1] if a else '?','->',b[0] if b else '?',b[1] if b else '?')
if __name__=='__main__':pr(sys.argv[1])
