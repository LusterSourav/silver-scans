import os, sys; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from graph import *
import graph as G
def mat_names():
    return [(i,f.read(f.off(i),'ID',0)['name'][2:]) for i,bl in enumerate(f.b.blocks) if bl[0]=='MA']
def mat_tree(i):
    m=f.read(f.off(i),'Material',0)
    nt=m['nodetree']
    if nt not in f.ptr:return m,None
    return m,f.read(f.off(f.ptr[nt]),'bNodeTree',1)
def dumpmat(i,name):
    m,nt=mat_tree(i)
    print('=== MA',name,'diffuse',[round(x,3) for x in (m['r'],m['g'],m['b'])] if 'r' in m else '', 'metal',round(m.get('metallic',-1),3),'rough',round(m.get('roughness',-1),3))
    if not nt:return
    off2ptr={f.off(i):p for p,i in f.ptr.items()}
    N={};S={}
    for o,n in lb(nt['nodes'],'bNode'):
        N[o]=n
        for so,s in lb(n['inputs'],'bNodeSocket'): S[so]=(n['name'],s['name'])
        for so,s in lb(n['outputs'],'bNodeSocket'): S[so]=(n['name'],s['name'])
    sock2={off2ptr[o]:v for o,v in S.items() if o in off2ptr}
    for o,n in N.items():
        ins=[]
        for so,s in lb(n['inputs'],'bNodeSocket'):
            v=G.val(s)
            if v is not None and s['type'] in (0,1,2,6): ins.append((s['name'],v))
        print('  ',n['idname'].replace('ShaderNode',''),'|',n['name'],'|',ins[:14])
    for _,l in lb(nt['links'],'bNodeLink'):
        a=sock2.get(l['fromsock']);b=sock2.get(l['tosock'])
        if a and b:print('    link',a,'->',b)
for i,n in mat_names(): dumpmat(i,n)
