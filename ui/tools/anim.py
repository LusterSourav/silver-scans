import os, sys; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from blend import *
f=File(os.environ.get('NEATBOX_BLEND', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'access', 'blender', '23.blend')))
def lbi(lb,sn,deep=1):
    p=lb['first']
    while p:
        i=f.ptr[p];st=f.read(f.off(i),sn,deep);yield i,st;p=st['next']
def actions():
    out={}
    for i,bl in enumerate(f.b.blocks):
        if bl[0]=='AC':
            a=f.read(f.off(i),'bAction',1);nm=f.read(f.off(i),'ID',0)['name'][2:]
            fcs=[]
            for fi,fc in lbi(a['curves'],'FCurve'):
                path=f.b.d[f.off(f.ptr[fc['rna_path']]):][:200].split(b'\0')[0].decode() if fc['rna_path'] in f.ptr else ''
                n=fc['totvert'];bz=[]
                if fc['bezt'] in f.ptr:
                    o=f.off(f.ptr[fc['bezt']]);sz=f.s.tlen['BezTriple']
                    for k in range(n):
                        b=f.read(o+k*sz,'BezTriple',0)
                        bz.append((b['vec'],b['ipo'],b['h1'],b['h2']))
                fcs.append(dict(path=path,idx=fc['array_index'],n=n,bz=bz,extrap=fc['extend']))
            out[nm]=fcs
    return out
if __name__=='__main__':
    A=actions()
    for k,v in A.items():
        print('ACTION',k)
        for c in v:
            fr=[round(b[0][3]) for b in c['bz']];val=[round(b[0][4],3) for b in c['bz']]
            print('   ',c['path'],c['idx'],'n=',c['n'],'frames',fr[:6],'...',fr[-1:] ,'vals',val[:6],'ipo',[b[1] for b in c['bz']][:3])
