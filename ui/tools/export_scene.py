import os
import sys, json, base64, math
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np
from blend import *
import io, contextlib
with contextlib.redirect_stdout(io.StringIO()):
    import meshes as M
    import graph as G
    from graph import lb

SRC = os.environ.get('NEATBOX_BLEND', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'access', 'blender', '23.blend'))
f = G.f

def idn(i): return f.read(f.off(i), 'ID', 0)['name'][2:]
def b64(a): return base64.b64encode(np.ascontiguousarray(a).tobytes()).decode()

# index blocks
OB, ME, MA, LA, CA, WO, SC, GR, AC = {}, {}, {}, {}, {}, {}, {}, {}, {}
for i, bl in enumerate(f.b.blocks):
    t = {'OB': OB, 'ME': ME, 'MA': MA, 'LA': LA, 'CA': CA, 'WO': WO, 'SC': SC, 'GR': GR, 'AC': AC}.get(bl[0])
    if t is not None: t[idn(i)] = i
ptr2name = {}
for p, i in f.ptr.items():
    if f.b.blocks[i][0] in ('OB', 'ME', 'MA', 'LA', 'CA', 'WO', 'GR'):
        ptr2name[p] = idn(i)

# Catmull Clark
def catmull_clark(V, F):
    V = np.asarray(V, dtype=np.float64)
    nF = len(F)
    fp = np.array([V[f_].mean(0) for f_ in F])
    emap = {}
    for fi, f_ in enumerate(F):
        k = len(f_)
        for j in range(k):
            a, b = f_[j], f_[(j + 1) % k]
            emap.setdefault((min(a, b), max(a, b)), []).append(fi)
    epos = {}
    edge_id = {}
    newV = list(V)
    vcount = len(V)
    fid = {}
    for fi in range(nF):
        fid[fi] = len(newV); newV.append(fp[fi])
    for e, fs in emap.items():
        a, b = e
        mid = (V[a] + V[b]) / 2
        if len(fs) == 2: p = (V[a] + V[b] + fp[fs[0]] + fp[fs[1]]) / 4
        else: p = mid
        edge_id[e] = len(newV); newV.append(p); epos[e] = mid
    # vertex update
    vf = [[] for _ in range(vcount)]
    ve = [[] for _ in range(vcount)]
    for fi, f_ in enumerate(F):
        for v in f_: vf[v].append(fi)
    for e in emap:
        ve[e[0]].append(e); ve[e[1]].append(e)
    for v in range(vcount):
        n = len(ve[v])
        if n == 0: continue
        bnd = [e for e in ve[v] if len(emap[e]) < 2]
        if len(bnd) >= 2:
            others = [(e[0] if e[1] == v else e[1]) for e in bnd[:2]]
            newV[v] = 0.75 * V[v] + 0.125 * (V[others[0]] + V[others[1]])
        else:
            Q = np.mean([fp[fi] for fi in vf[v]], axis=0)
            R = np.mean([epos[e] for e in ve[v]], axis=0)
            newV[v] = (Q + 2 * R + (n - 3) * V[v]) / n
    NF = []
    for fi, f_ in enumerate(F):
        k = len(f_)
        for j in range(k):
            a = f_[j]; b = f_[(j + 1) % k]; z = f_[(j - 1) % k]
            NF.append([a, edge_id[(min(a, b), max(a, b))], fid[fi], edge_id[(min(a, z), max(a, z))]])
    return np.array(newV), NF

POS = None  # set per mesh before triangulating
def _earclip(f_):
    P = POS[f_]
    n = np.zeros(3)
    for i in range(len(P)):  # Newell normal
        a, b = P[i], P[(i + 1) % len(P)]
        n += [(a[1] - b[1]) * (a[2] + b[2]), (a[2] - b[2]) * (a[0] + b[0]), (a[0] - b[0]) * (a[1] + b[1])]
    ax = int(np.argmax(np.abs(n)))
    uv = np.delete(P, ax, axis=1)
    if n[ax] < 0: uv[:, 0] = -uv[:, 0]
    idx = list(range(len(f_))); T = []
    def cross(o, a, b): return (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0])
    guard = 0
    while len(idx) > 3 and guard < 10000:
        guard += 1
        m = len(idx); found = False
        for k in range(m):
            i0, i1, i2 = idx[(k - 1) % m], idx[k], idx[(k + 1) % m]
            A, B, C = uv[i0], uv[i1], uv[i2]
            if cross(A, B, C) <= 1e-12: continue
            ok = True
            for j in idx:
                if j in (i0, i1, i2): continue
                Pp = uv[j]
                if cross(A, B, Pp) >= -1e-12 and cross(B, C, Pp) >= -1e-12 and cross(C, A, Pp) >= -1e-12:
                    if not (np.allclose(Pp, A) or np.allclose(Pp, B) or np.allclose(Pp, C)): ok = False; break
            if ok:
                T.append([f_[i0], f_[i1], f_[i2]]); idx.pop(k); found = True; break
        if not found:  # degenerate fall back to fan for the rest
            for j in range(1, len(idx) - 1): T.append([f_[idx[0]], f_[idx[j]], f_[idx[j + 1]]])
            return T
    T.append([f_[idx[0]], f_[idx[1]], f_[idx[2]]])
    return T

def triangulate(F):
    T = []
    for f_ in F:
        if len(f_) <= 4 or POS is None:
            for j in range(1, len(f_) - 1): T.append([f_[0], f_[j], f_[j + 1]])
        else:
            T += _earclip(list(f_))
    return T

# meshes
mesh_cache = {}
def export_mesh(name, subd):
    key = (name, subd)
    if key in mesh_cache: return mesh_cache[key]
    r = M.read_mesh(f, ME[name])
    pos = r['pos'].astype(np.float64); cv = r['cv']; offs = r['offs']
    F = [list(cv[offs[k]:offs[k + 1]]) for k in range(r['nf'])]
    mi = list(r['mat']) if r['mat'] is not None else [0] * len(F)
    for _ in range(subd):
        # carry material through subdivision every child face inherits parent
        newmi = []
        for fi, f_ in enumerate(F): newmi += [mi[fi]] * len(f_)
        pos, F = catmull_clark(pos, F); mi = newmi
    global POS
    POS = np.asarray(pos)
    order = sorted(range(len(F)), key=lambda k: mi[k])
    idx = []; groups = []
    for k in order:
        tris = triangulate([F[k]])
        if not groups or groups[-1][0] != mi[k]: groups.append([mi[k], len(idx) * 3, 0])
        for t in tris: idx += t
        groups[-1][2] += len(tris) * 3
    out = dict(pos=b64(pos.astype(np.float32)), idx=b64(np.array(idx, dtype=np.uint32)), nv=len(pos), ni=len(idx),
               groups=[dict(m=g[0], start=g[1], count=g[2]) for g in groups])
    mesh_cache[key] = out
    return out

# matrices
def euler_xyz(r):
    cx, cy, cz = [math.cos(x) for x in r]; sx, sy, sz = [math.sin(x) for x in r]
    Rx = np.array([[1, 0, 0], [0, cx, -sx], [0, sx, cx]]); Ry = np.array([[cy, 0, sy], [0, 1, 0], [-sy, 0, cy]]); Rz = np.array([[cz, -sz, 0], [sz, cz, 0], [0, 0, 1]])
    return Rz @ Ry @ Rx
def quat_mat(q):
    w, x, y, z = q; n = math.sqrt(w*w+x*x+y*y+z*z) or 1; w, x, y, z = w/n, x/n, y/n, z/n
    return np.array([[1-2*(y*y+z*z), 2*(x*y-z*w), 2*(x*z+y*w)], [2*(x*y+z*w), 1-2*(x*x+z*z), 2*(y*z-x*w)], [2*(x*z-y*w), 2*(y*z+x*w), 1-2*(x*x+y*y)]])
def local_matrix(o):
    Mx = np.eye(4)
    R = quat_mat(o['quat']) if o['rotmode'] == 0 else euler_xyz(o['rot'])
    S = np.diag(o['size'])
    Mx[:3, :3] = R @ S
    Mx[:3, 3] = o['loc']
    return Mx
def parentinv(o):
    return np.array(o['parentinv']).reshape(4, 4).T

# scenes
def coll_objects(ci):
    c = f.read(f.off(ci), 'Collection', 1)
    names = []
    p = c['gobject']['first']
    while p:
        j = f.ptr[p]; co = f.read(f.off(j), 'CollectionObject', 0); names.append(ptr2name[co['ob']]); p = co['next']
    p = c['children']['first']
    while p:
        j = f.ptr[p]; ch = f.read(f.off(j), 'CollectionChild', 0); names += coll_objects(f.ptr[ch['collection']]); p = ch['next']
    return names

def read_materials():
    mats = {}
    for name, i in MA.items():
        m, nt = (lambda a: a)(__import__('mats').mat_tree(i)) if False else (None, None)
    return mats

import mats as MT
def material_info(name):
    i = MA[name]; m, nt = MT.mat_tree(i)
    info = dict(name=name, kind='principled')
    if nt is None: return info
    for o, nd in lb(nt['nodes'], 'bNode'):
        idn_ = nd['idname']
        if idn_ == 'ShaderNodeBsdfPrincipled':
            v = {s['name']: G.val(s) for _, s in lb(nd['inputs'], 'bNodeSocket')}
            info.update(kind='principled', color=v['Base Color'][:3], metallic=v['Metallic'], roughness=v['Roughness'], ior=v['IOR'],
                        transmission=v['Transmission Weight'], emission=v['Emission Color'][:3], emissionStrength=v['Emission Strength'])
        elif idn_ == 'ShaderNodeBsdfGlass':
            v = {s['name']: G.val(s) for _, s in lb(nd['inputs'], 'bNodeSocket')}
            info.update(kind='glass', color=v['Color'][:3], roughness=v['Roughness'], ior=v['IOR'])
        elif idn_ == 'ShaderNodeEmission':
            v = {s['name']: G.val(s) for _, s in lb(nd['inputs'], 'bNodeSocket')}
            info.update(kind='emission', color=v['Color'][:3], strength=v['Strength'])
    return info

def obj_data(name):
    i = OB[name]; o = f.read(f.off(i), 'Object', 1)
    mods = []
    p = o['modifiers']['first']
    while p:
        j = f.ptr[p]; m0 = f.read(f.off(j), 'ModifierData', 0)
        d = dict(name=m0['name'], type=m0['type'])
        if m0['type'] == 1:
            m = f.read(f.off(j), 'SubsurfModifierData', 0); d['levels'] = m['levels']; d['render'] = m['renderLevels']
        if m0['type'] == 57:
            m = f.read(f.off(j), 'NodesModifierData', 0)
            d['group'] = ptr2name.get(m['node_group']) or (f.read(f.off(f.ptr[m['node_group']]), 'ID', 0)['name'][2:] if m['node_group'] in f.ptr else None)
        mods.append(d); p = m0['next']
    return o, mods

def mesh_materials(meshname):
    m = f.read(f.off(ME[meshname]), 'Mesh', 0)
    arr = []
    if m['mat'] in f.ptr:
        base = f.off(f.ptr[m['mat']])
        for k in range(m['totcol']):
            p = struct.unpack('<Q', f.b.d[base + 8 * k: base + 8 * k + 8])[0]
            arr.append(ptr2name.get(p))
    return arr

def build_set(scene_name):
    si = SC[scene_name]; sc = f.read(f.off(si), 'Scene', 0)
    names = coll_objects(f.ptr[sc['master_collection']])
    cam = ptr2name.get(sc['camera']); world = ptr2name.get(sc['world'])
    nodes = []
    used_meshes = {}
    for n in names:
        o, mods = obj_data(n)
        t = o['type']
        node = dict(name=n, type=t, parent=ptr2name.get(o['parent']),
                    matrix=(parentinv(o) @ local_matrix(o)).flatten(order='F').tolist() if o['parent'] in ptr2name else local_matrix(o).flatten(order='F').tolist(),
                    rotmode=o['rotmode'], loc=list(o['loc']), rot=list(o['rot']), size=list(o['size']), quat=list(o['quat']), pinv=(parentinv(o).flatten(order='F').tolist() if o['parent'] in ptr2name else None), hide=bool(o['restrictflag'] & 4), mods=mods)
        if t == 1:
            mn = ptr2name[o['data']]
            sub = 0
            for md in mods:
                if md['type'] == 1: sub = min(md['render'] if md['render'] else md['levels'], 2 if n.split('.')[0] in ('head', 'body', 'cam', 'cam screw') else 1)
            node['mesh'] = mn + '#%d' % sub
            used_meshes[mn + '#%d' % sub] = (mn, sub)
            node['mats'] = mesh_materials(mn)
            node['gn'] = next((md['group'] for md in mods if md['type'] == 57), None)
        elif t == 10:
            node['light'] = ptr2name[o['data']]
        elif t == 11:
            node['camera'] = ptr2name[o['data']]
        nodes.append(node)
    return dict(scene=scene_name, camera=cam, world=world, nodes=nodes, used_meshes=used_meshes)

def light_info(name):
    l = f.read(f.off(LA[name]), 'Lamp', 0)
    return dict(type=l['type'], color=[l['r'], l['g'], l['b']], energy=l['energy_new'] if 'energy_new' in l else 0, shape=l['area_shape'], size=l['area_size'], sizey=l['area_sizey'], radius=l['radius'])
def cam_info(name):
    c = f.read(f.off(CA[name]), 'Camera', 0)
    return dict(type=c['type'], ortho=c['ortho_scale'], lens=c['lens'], sensor=c['sensor_x'], sensorY=c['sensor_y'], clipsta=c['clipsta'], clipend=c['clipend'])
def world_info(name):
    w = f.read(f.off(WO[name]), 'World', 0); return dict(color=[w['horr'], w['horg'], w['horb']])

import anim as AN
ACT = AN.actions()
def ipolist(c): return [dict(co=[b[0][3], b[0][4]], hl=[b[0][0], b[0][1]], hr=[b[0][6], b[0][7]], ipo=b[1]) for b in c['bz']]
def action_json(name):
    return [dict(path=c['path'], idx=c['idx'], keys=ipolist(c)) for c in ACT[name]]

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'assets', 'scene', 'scene.json')
if __name__ == '__main__':
    out = dict(fps=30, frames=[1, 250], sets={}, meshes={}, materials={}, lights={}, cameras={}, worlds={}, actions={})
    for sn, key in (('Scene black', 'dark'), ('Scene white', 'light')):
        s = build_set(sn)
        for k, (mn, sub) in s.pop('used_meshes').items():
            if k not in out['meshes']: out['meshes'][k] = export_mesh(mn, sub)
        for nd in s['nodes']:
            for m in nd.get('mats', []):
                if m and m not in out['materials']: out['materials'][m] = material_info(m)
            if 'light' in nd: out['lights'][nd['light']] = light_info(nd['light'])
            if 'camera' in nd: out['cameras'][nd['camera']] = cam_info(nd['camera'])
        if s['world']: out['worlds'][s['world']] = world_info(s['world'])
        out['sets'][key] = s
    import hashlib
    canon = {}; alias = {}
    for k, m in out['meshes'].items():
        h = hashlib.md5((m['pos'] + m['idx']).encode()).hexdigest()
        if h in canon: alias[k] = canon[h]
        else: canon[h] = k
    for k in alias: del out['meshes'][k]
    for s_ in out['sets'].values():
        for n_ in s_['nodes']:
            if n_.get('mesh') in alias: n_['mesh'] = alias[n_['mesh']]
    out['actions'] = {k: action_json(k) for k in ACT}
    json.dump(out, open(OUT, 'w'), default=lambda o: o.item() if hasattr(o,'item') else str(o))
    import os
    print('size MB', round(os.path.getsize(OUT) / 1e6, 2), 'meshes', len(out['meshes']), 'nodes', {k: len(v['nodes']) for k, v in out['sets'].items()})
    print('materials', list(out['materials']))
