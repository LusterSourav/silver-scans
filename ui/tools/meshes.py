import os, sys; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from blend import *
import numpy as np
def layers(f,cd):
    out={}
    n=cd['totlayer']; p=cd['layers']
    if not p or p not in f.ptr:return out
    base=f.off(f.ptr[p]); sz=f.s.tlen['CustomDataLayer']
    for k in range(n):
        L=f.read(base+k*sz,'CustomDataLayer',0)
        out.setdefault(L['name'],[]).append(L)
    return out
def arr(f,ptr,dtype,cols=1):
    if not ptr or ptr not in f.ptr:return None
    i=f.ptr[ptr];bl=f.b.blocks[i];o=f.off(i)
    a=np.frombuffer(f.b.d,dtype=dtype,count=bl[1]//np.dtype(dtype).itemsize,offset=o)
    return a.reshape(-1,cols) if cols>1 else a
def read_mesh(f,i):
    m=f.read(f.off(i),'Mesh',0)
    V=layers(f,f.read(f.off(i)+264,'CustomData',0)) if False else None
    vd=f.read(f.off(i)+f.s.fields('Mesh')['vdata'][0],'CustomData',0)
    ld=f.read(f.off(i)+f.s.fields('Mesh')['ldata'][0],'CustomData',0)
    pd=f.read(f.off(i)+f.s.fields('Mesh')['pdata'][0],'CustomData',0)
    Lv=layers(f,vd);Ll=layers(f,ld);Lp=layers(f,pd)
    pos=arr(f,Lv['position'][0]['data'],'<f4',3)
    cv=arr(f,Ll['.corner_vert'][0]['data'],'<i4')
    offs=arr(f,m['poly_offset_indices'],'<i4')
    uv=None
    for k,v in Ll.items():
        if not k.startswith('.') and v[0]['type']==49: uv=arr(f,v[0]['data'],'<f4',2);break
    sharp=arr(f,Lp['sharp_face'][0]['data'],'u1') if 'sharp_face' in Lp else None
    mat=arr(f,Lp['material_index'][0]['data'],'<i4') if 'material_index' in Lp else None
    return dict(name=f.read(f.off(i),'ID',0)['name'][2:],nv=m['totvert'],nf=m['totpoly'],nl=m['totloop'],pos=pos,cv=cv,offs=offs,uv=uv,sharp=sharp,mat=mat,
                vl=list(Lv),ll=list(Ll),pl=list(Lp),mats=m['mat'],totcol=m['totcol'])
if __name__=='__main__':
    f=File(os.environ.get('NEATBOX_BLEND', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'access', 'blender', '23.blend')))
    for i,bl in enumerate(f.b.blocks):
        if bl[0]=='ME':
            nm=f.read(f.off(i),'ID',0)['name'][2:]
            if nm in ('Circle','Plane','Plane.002','Plane.003','Circle.001','Gear','Cube.015','Plane.004','Sphere.002','Cylinder.003'):
                r=read_mesh(f,i)
                print(nm,r['nv'],r['nf'],r['nl'],r['vl'],r['ll'],r['pl'],r['pos'].min(0) if r['pos'] is not None else None,r['pos'].max(0) if r['pos'] is not None else None, 'uv' if r['uv'] is not None else '-')
