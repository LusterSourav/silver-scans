import os, sys; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from blend import *
f=File(sys.argv[2] if len(sys.argv)>2 else os.environ.get('NEATBOX_BLEND', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'access', 'blender', '23.blend')))
def lb(lbd,sn):
    p=lbd['first']
    while p:
        i=f.ptr[p];o=f.off(i);st=f.read(o,sn,1);yield o,st;p=st['next']
def sockval(sk):
    dp=sk['default_value']
    if not dp or dp not in f.ptr:return None
    o=f.off(f.ptr[dp]);t=sk['type'];d=f.b.d
    if t==0: return round(struct.unpack('<f',d[o:o+4])[0],4)
    if t==1: return struct.unpack('<i',d[o:o+4])[0]
    if t==2: return bool(d[o])
    if t==3: return [round(x,4) for x in struct.unpack('<3f',d[o:o+12])]
    if t==5: return [round(x,4) for x in struct.unpack('<4f',d[o:o+16])]
    if t==4: return d[o:o+64].split(b'\0')[0].decode('latin1')
    if t==7 or t==8:
        p=struct.unpack('<Q',d[o:o+8])[0]
        return 'ID:'+f.read(f.off(f.ptr[p]),'ID',0)['name'][2:] if p in f.ptr else None
    return None
def tree(name):
    for i,bl in enumerate(f.b.blocks):
        if bl[0]=='NT' and f.read(f.off(i),'ID',0)['name'][2:]==name:
            return f.read(f.off(i),'bNodeTree',1)
def dump(name):
    nt=tree(name); nodes={}
    for o,n in lb(nt['nodes'],'bNode'):
        ins=[(s['name'],s['type'],sockval(s),s['identifier']) for _,s in lb(n['inputs'],'bNodeSocket')]
        outs=[(s['name'],s['identifier']) for _,s in lb(n['outputs'],'bNodeSocket')]
        # socket ptr map for links
        sp={}
        for so,s in lb(n['inputs'],'bNodeSocket'): sp[so]=('in',s['identifier'])
        nodes[f.ptr and (f.b.blocks[0] and None)]=None
        nodes[o]=dict(id=n['idname'],name=n['name'],label=n['label'],ins=ins,outs=outs,storage=n['storage'],type=n['type'],c=(n['custom1'],n['custom2']),parent=n['parent'])
    nodes.pop(None,None)
    return nt,nodes
if __name__=='__main__':
    nt,nodes=dump(sys.argv[1])
    byptr={}
    for i,bl in enumerate(f.b.blocks):
        pass
    print('TREE',sys.argv[1],len(nodes))
    for o,n in nodes.items():
        vals=[(a,c) for a,b,c,d in n['ins'] if c is not None]
        print(n['id'],'|',n['name'],'|',n['c'],vals)
