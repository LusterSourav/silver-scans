import * as THREE from "three";
import { TTFLoader } from "three/examples/jsm/loaders/TTFLoader.js";
import { Font } from "three/examples/jsm/loaders/FontLoader.js";
import { TextGeometry } from "three/examples/jsm/geometries/TextGeometry.js";
import { loadClothGhost } from "./cloth-ghost.js";
import { createGas } from "./gas.js";

/*
   Crimson Circuit Veil everything in the poster that is not the droid
   The droid the glowing wires and the pit come from scene.json (see scene.js)
   This module adds in poster pixel coordinates (1672x941)
     three rows of cracked stone lettering that shatter and re form
     a ghost that follows the pointer
     red haze ember particles rocks and the stepped platform
   Placement is done by projecting poster pixels onto depth planes through a
   reference camera so the layout matches tools/fingerprint.py element boxes
*/

export const POSTER = { w: 1672, h: 941 };
// Reference camera the poster framing (16 9) Other aspect ratios keep the same world layout
// Measured on the poster the pit glow and platform sit near the bottom (pit centre at y ~ 770 px = 82%) the droid hovers
// above them with its feet in the glow, and the front half of the platform spans y 780..860.
// 133 px per world unit (droid 3.1 units tall over ~415 px); a 14 degree downward view makes a platform of radius 3 show
// ~95 px of front ring below the pit centre, which is what the poster shows.
export const FRAME = { dist: 12, elev: THREE.MathUtils.degToRad(14), target: new THREE.Vector3(0.04, 2.18, -0.544) };
FRAME.fov = THREE.MathUtils.radToDeg(2 * Math.atan(3.535 / FRAME.dist));   // 941 px = 7.07 units at the target plane
// The poster's droid is squatter than the model, so it is scaled up about its feet and lowered into the pit until the head
// sits where the poster has it. The lift is added to the animated height (from minus 2.69 to minus 1.84) so the intro still rises out of the pit
export const CRIMSON_ROBOT = { scale: 1.45, lift: 0.36, legUp: 0 };   // legUp optional leg tuck (robot space units) 0 keeps the full legs reaching down into the holo pit
// ?debug&rs=&rl=&lu= override scale / lift / leg retraction for layout tuning
if (typeof location !== "undefined" && /[?&]debug\b/.test(location.search)) {
  const q = new URLSearchParams(location.search);
  if (q.has("rs")) CRIMSON_ROBOT.scale = +q.get("rs"); if (q.has("rl")) CRIMSON_ROBOT.lift = +q.get("rl"); if (q.has("lu")) CRIMSON_ROBOT.legUp = +q.get("lu");
}

// Lettering ghost and haze are camera facing layers behind the droid A real vertical wall would sink below the
// floor at this camera angle so every layer is placed in "layer space" x right y up z toward the camera
const LETTER_Z = -6.0;
const GHOST_Z = -3.6;
const ROWS = [
  { text: "SHIELD OF CODE", rect: [305, 50, 1385, 215] },
  { text: "TRACE OF BUGS", rect: [285, 235, 1405, 385] },
  { text: "CORE OF LOCK", rect: [275, 405, 1420, 560] },
];
const GHOST_HEAD_PX = [845, 300];   // centre of the ghost's dome in the poster
const GHOST_DOME_PX = 92;           // dome radius in poster pixels
const GHOST_SIZE = 0.82;            // the cloth ghost reads larger than the poster's, so it is drawn a little smaller

function rng(seed) { let s = seed >>> 0; return () => ((s = (s * 1664525 + 1013904223) >>> 0) / 4294967296); }
const smooth01 = (t) => t * t * (3 - 2 * t);

/** Reference camera (poster framing). Its orientation defines layer space. */
function makeRefCamera() {
  const c = new THREE.PerspectiveCamera(FRAME.fov, POSTER.w / POSTER.h, 0.1, 100);
  c.position.copy(FRAME.target).add(new THREE.Vector3(0, Math.sin(FRAME.elev), Math.cos(FRAME.elev)).multiplyScalar(FRAME.dist));
  c.lookAt(FRAME.target); c.updateMatrixWorld(true); c.updateProjectionMatrix();
  return c;
}
const TAN_HALF = Math.tan(THREE.MathUtils.degToRad(FRAME.fov / 2));
/** Poster pixel to a point in layer space on the plane at layer depth z (z < 0 is behind the target plane). */
function pxToLayer(px, py, z) {
  const dist = FRAME.dist - z, halfH = dist * TAN_HALF, halfW = halfH * (POSTER.w / POSTER.h);
  return new THREE.Vector3(((px / POSTER.w) * 2 - 1) * halfW, (1 - (py / POSTER.h) * 2) * halfH, z);
}

/* Procedural cracked red stone */
function makeStoneTextures(size = 512) {
  const r = rng(11), N = 48, grid = new Float32Array((N + 1) * (N + 1)).map(() => r());
  const vn = (x, y) => {                       // tiling value noise, x,y in 0..1
    x *= N; y *= N; const xi = Math.floor(x) % N, yi = Math.floor(y) % N, xf = x - Math.floor(x), yf = y - Math.floor(y);
    const a = grid[yi * (N + 1) + xi], b = grid[yi * (N + 1) + xi + 1], c = grid[(yi + 1) * (N + 1) + xi], d = grid[(yi + 1) * (N + 1) + xi + 1];
    const u = smooth01(xf), v = smooth01(yf);
    return (a * (1 - u) + b * u) * (1 - v) + (c * (1 - u) + d * u) * v;
  };
  const S = 70, seeds = Array.from({ length: S }, () => [r(), r(), r()]);
  const col = document.createElement("canvas"), emi = document.createElement("canvas");
  col.width = col.height = emi.width = emi.height = size;
  const cc = col.getContext("2d"), ec = emi.getContext("2d");
  const ci = cc.createImageData(size, size), ei = ec.createImageData(size, size);
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
    const u = x / size, v = y / size;
    let d1 = 9, d2 = 9, id = 0;
    for (let k = 0; k < S; k++) {              // wrapped voronoi
      let dx = Math.abs(seeds[k][0] - u); dx = Math.min(dx, 1 - dx);
      let dy = Math.abs(seeds[k][1] - v); dy = Math.min(dy, 1 - dy);
      const d = dx * dx + dy * dy;
      if (d < d1) { d2 = d1; d1 = d; id = k; } else if (d < d2) d2 = d;
    }
    const edge = Math.sqrt(d2) - Math.sqrt(d1);              // 0 on a crack line
    const crack = 1 - Math.min(1, edge / 0.014);
    const n = vn(u, v) * 0.5 + vn((u * 3) % 1, (v * 3) % 1) * 0.3 + vn((u * 9) % 1, (v * 9) % 1) * 0.2;
    const cell = 0.65 + 0.35 * seeds[id][2];
    let R = (105 + 90 * n) * cell, G = (4 + 11 * n) * cell, B = (2 + 6 * n) * cell;
    const k = (y * size + x) * 4, dark = 1 - crack * 0.92;
    ci.data[k] = R * dark; ci.data[k + 1] = G * dark; ci.data[k + 2] = B * dark; ci.data[k + 3] = 255;
    const glow = crack * (seeds[id][2] > 0.55 ? 1 : 0.15) * (0.4 + 0.6 * n);
    ei.data[k] = 255 * glow; ei.data[k + 1] = 90 * glow; ei.data[k + 2] = 18 * glow; ei.data[k + 3] = 255;
  }
  cc.putImageData(ci, 0, 0); ec.putImageData(ei, 0, 0);
  const mk = (cv, srgb) => { const t = new THREE.CanvasTexture(cv); t.wrapS = t.wrapT = THREE.RepeatWrapping; t.anisotropy = 4; if (srgb) t.colorSpace = THREE.SRGBColorSpace; return t; };
  return { map: mk(col, true), emissive: mk(emi, true), bump: mk(col, false) };
}

const radialTexture = (stops) => {
  const c = document.createElement("canvas"); c.width = c.height = 128;
  const g = c.getContext("2d"), gr = g.createRadialGradient(64, 64, 0, 64, 64, 64);
  stops.forEach(([p, col]) => gr.addColorStop(p, col));
  g.fillStyle = gr; g.fillRect(0, 0, 128, 128);
  const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; return t;
};

/* Shaders */
const NOISE = /* glsl */ `
  float h21(vec2 p){ p = fract(p*vec2(123.34, 456.21)); p += dot(p, p+45.32); return fract(p.x*p.y); }
  float vn(vec2 p){ vec2 i=floor(p), f=fract(p); f=f*f*(3.0-2.0*f);
    return mix(mix(h21(i),h21(i+vec2(1,0)),f.x), mix(h21(i+vec2(0,1)),h21(i+vec2(1,1)),f.x), f.y); }
  float fbm(vec2 p){ float a=0.5, s=0.0; for(int i=0;i<4;i++){ s+=a*vn(p); p=p*2.03+vec2(7.1,3.7); a*=0.5; } return s; }
`;

function hazeMaterial({ color, strength, scale, speed, mode }) {
  return new THREE.ShaderMaterial({
    transparent: true, depthWrite: false, toneMapped: false,
    uniforms: { uT: { value: 0 }, uColor: { value: new THREE.Color(...color) }, uK: { value: strength }, uScale: { value: scale }, uSpeed: { value: speed }, uMode: { value: mode }, uPulse: { value: 0 }, uSize: { value: new THREE.Vector2(1, 1) } },
    vertexShader: "varying vec2 vUv; void main(){ vUv = uv; gl_Position = projectionMatrix*modelViewMatrix*vec4(position,1.0); }",
    fragmentShader: /* glsl */ `
      varying vec2 vUv; uniform float uT, uK, uScale, uSpeed, uMode, uPulse; uniform vec3 uColor; uniform vec2 uSize;
      ${NOISE}
      void main(){
        vec2 w = (vUv - 0.5) * uSize;                 // position in world units from the plane centre
        vec2 p = vUv*uScale*(uSize/17.0);
        float n = fbm(p + vec2(uT*uSpeed, -uT*uSpeed*0.35)) * 0.75 + fbm(p*2.1 - vec2(uT*uSpeed*0.6, 0.0)) * 0.25;
        float m;
        if (uMode < 0.5) {            // back glow radial around the centre behind the letters
          float r = length(w*vec2(1.0,1.45)) / 7.5;
          m = (1.0 - smoothstep(0.0, 1.0, r)) * (0.35 + 0.8*n);
        } else if (uMode < 1.5) {     // mid haze fills the middle band
          float band = smoothstep(0.0, 0.45, vUv.y) * (1.0 - smoothstep(0.55, 1.0, vUv.y));
          m = band * smoothstep(0.30, 0.8, n) * (1.0 - smoothstep(3.0, 9.0, abs(w.x))) * (1.0 - 0.7*(1.0 - smoothstep(0.0, 2.5, abs(w.x))));
        } else {                      // floor fog heavy at the bottom thins upward
          m = (1.0 - smoothstep(0.0, 0.5, vUv.y)) * smoothstep(0.25, 0.85, n + (1.0-vUv.y)*0.35) * (1.0 - smoothstep(5.0, 13.0, abs(w.x)));
        }
        float al = clamp(m*uK, 0.0, 1.0); if (!(al > 0.0)) discard;   // also drops NaN
        gl_FragColor = vec4(uColor * (1.0 + uPulse), al);
      }`,
  });
}

const GHOST_VS = /* glsl */ `
  uniform float uT, uScatter; varying vec3 vN, vV; varying float vH; varying float vA;
  void main(){
    vec3 p = position;
    float h = clamp((p.y + 2.6) / 3.6, 0.0, 1.0);         // 0 at the hem, 1 at the crown
    float a = atan(p.x, p.z);
    float k = pow(1.0 - h, 1.6);
    float w = sin(a*5.0 + uT*1.7 + p.y*2.4)*0.085 + sin(a*3.0 - uT*1.15 + p.y*1.7)*0.06 + sin(a*9.0 + uT*2.6)*0.025;
    p.xz *= 1.0 + w*k*1.8;
    p.x += sin(uT*0.9 + p.y*1.3)*0.07*k;
    p.y += sin(a*4.0 + uT*2.1)*0.08*k*k;
    vec4 mv = modelViewMatrix * vec4(p, 1.0);
    vN = normalize(normalMatrix * normalize(vec3(p.x, 0.25, p.z)));
    vV = normalize(-mv.xyz); vH = h; vA = a;
    gl_Position = projectionMatrix * mv;
  }`;
const GHOST_FS = /* glsl */ `
  uniform float uT, uFlash; uniform vec3 uRim, uBase; varying vec3 vN, vV; varying float vH, vA;
  ${NOISE}
  void main(){
    float fres = pow(1.0 - abs(dot(normalize(vN), normalize(vV))), 3.4);
    float streak = fbm(vec2(vA*4.0, vH*3.0 - uT*0.18));
    vec3 body = mix(uBase*0.45, uBase*1.5, streak);
    float crown = smoothstep(0.55, 1.0, vH);
    vec3 col = body + uRim*fres*(1.2 + 2.2*crown) + vec3(1.0,0.22,0.06)*crown*0.3*(0.6+streak);
    col *= 1.0 + uFlash*1.5;
    float alpha = smoothstep(0.0, 0.38, vH) * (0.42 + 0.5*fres + 0.2*streak);
    gl_FragColor = vec4(col, clamp(alpha, 0.0, 0.96));
  }`;

const EMBER_VS = /* glsl */ `
  attribute vec4 aSeed; uniform float uT, uPulse, uPx; varying float vF; varying float vK;
  void main(){
    float life = fract(aSeed.x + uT*aSeed.y*0.045);
    vec3 p = position;
    p.y += life * (4.5 + aSeed.z*3.0);
    p.x += sin(uT*0.7 + aSeed.w*30.0)*0.25 + life*0.5*(aSeed.w-0.5)*2.0;
    p.z += cos(uT*0.5 + aSeed.x*20.0)*0.2;
    vF = 0.55 + 0.45*sin(uT*(3.0+aSeed.y*5.0) + aSeed.w*40.0);
    vK = smoothstep(0.0, 0.08, life) * (1.0 - smoothstep(0.55, 1.0, life));
    vec4 mv = modelViewMatrix * vec4(p, 1.0);
    gl_PointSize = (0.8 + aSeed.z*1.6 + uPulse*3.0) * uPx / -mv.z;
    gl_Position = projectionMatrix * mv;
  }`;
const EMBER_FS = /* glsl */ `
  varying float vF, vK; uniform float uPulse;
  void main(){
    vec2 c = gl_PointCoord - 0.5; float d = length(c);
    float a = (1.0 - smoothstep(0.0, 0.5, d)); a *= a;
    gl_FragColor = vec4(vec3(2.4, 0.6, 0.12) * (1.0 + uPulse*1.5), a * vF * vK * 0.8);
  }`;

/*
*/
export function createCrimson({ scene, renderer }) {
  const group = new THREE.Group(); group.visible = false; scene.add(group);
  const ref = makeRefCamera();
  const camera = new THREE.PerspectiveCamera(FRAME.fov, POSTER.w / POSTER.h, 0.1, 120);
  // layer space same orientation as the reference camera origin at the frame centre
  const layer = new THREE.Group(); layer.position.copy(FRAME.target); layer.quaternion.copy(ref.quaternion); group.add(layer);
  const qInv = ref.quaternion.clone().invert();
  const worldToLayer = (w) => w.clone().sub(FRAME.target).applyQuaternion(qInv);
  const api = { group, camera, ready: null, shattered: false, ghost: null, glyphs: [], debug: {} };

  /* Lights. The ghost lights the letters and a red glow sits behind them */
  const ghostLight = new THREE.PointLight(0xff3a0c, 14, 6.5, 1.6); layer.add(ghostLight);
  const backLight = new THREE.PointLight(0xc0140a, 5, 16, 1.5); backLight.position.set(0, 0.4, -8.5); layer.add(backLight);
  const sideL = new THREE.PointLight(0xa01008, 2, 10, 1.7); sideL.position.set(-5.5, 0, -4.5); layer.add(sideL);
  const sideR = new THREE.PointLight(0xa01008, 2, 10, 1.7); sideR.position.set(5.5, 0, -4.5); layer.add(sideR);
  // rim lights warm glints on the droid glossy shell as in the poster (ghost glow from behind pit glow from below)
  const rimL = new THREE.PointLight(0xff8a3a, 8, 8, 1.8); rimL.position.set(-2.6, 0.2, -2.2); layer.add(rimL);
  const rimR = new THREE.PointLight(0xff4a14, 3, 4.5, 2.0); rimR.position.set(1.6, 0.4, -2.8); layer.add(rimR);
  const hemi = new THREE.HemisphereLight(0x3a0604, 0x050000, 0.1); group.add(hemi);

  /* Atmosphere */
  const hazes = [];
  const haze = (opts, w, h, pos) => {
    const m = new THREE.Mesh(new THREE.PlaneGeometry(w, h), hazeMaterial(opts));
    m.position.set(...pos); m.material.uniforms.uSize.value.set(w, h); layer.add(m); hazes.push(m); return m;
  };
  const backGlow = haze({ color: [1.1, 0.045, 0.015], strength: 0.42, scale: 3.0, speed: 0.02, mode: 0 }, 30, 17, [0.1, 0.0, -7.4]);
  const midHaze = haze({ color: [0.7, 0.03, 0.012], strength: 0.2, scale: 4.0, speed: 0.035, mode: 1 }, 26, 14, [0, 0.0, -4.8]);
  const floorFog = haze({ color: [0.9, 0.05, 0.016], strength: 0.24, scale: 5.0, speed: 0.05, mode: 2 }, 15, 8.5, [0, 0.0, 2.6]);
  floorFog.renderOrder = 5;

  /* Rolling gas behind the letters (src/gas.js). ?gas=0 turns it off. */
  const GAS_Z = -8.6;
  let gas = null;
  if (!(typeof location !== "undefined" && /[?&]gas=0\b/.test(location.search))) {
    const g0 = pxToLayer(0, 0, GAS_Z), g1 = pxToLayer(POSTER.w, POSTER.h, GAS_Z);
    // 1.7x the poster frame covers the pointer parallax and the wider field of view on portrait screens
    gas = createGas({ width: (g1.x - g0.x) * 1.7, height: (g0.y - g1.y) * 1.5 });
    gas.baseH = (g0.y - g1.y) * 1.5;
    gas.mesh.position.set(0, -0.6, GAS_Z); layer.add(gas.mesh);
  }

  /* Embers */
  const EMBERS = 260, ep = new Float32Array(EMBERS * 3), es = new Float32Array(EMBERS * 4), er = rng(5);
  for (let i = 0; i < EMBERS; i++) {
    ep.set([(er() - 0.5) * 12.5, -0.2 + er() * 1.0, -4.5 + er() * 8.5], i * 3);
    es.set([er(), 0.4 + er(), er(), er()], i * 4);
  }
  const eg = new THREE.BufferGeometry(); eg.setAttribute("position", new THREE.BufferAttribute(ep, 3)); eg.setAttribute("aSeed", new THREE.BufferAttribute(es, 4));
  const emberMat = new THREE.ShaderMaterial({ transparent: true, depthWrite: false, blending: THREE.AdditiveBlending, toneMapped: false,
    uniforms: { uT: { value: 0 }, uPulse: { value: 0 }, uPx: { value: 520 } }, vertexShader: EMBER_VS, fragmentShader: EMBER_FS });
  const embers = new THREE.Points(eg, emberMat); embers.frustumCulled = false; group.add(embers);

  /* Ghost */
  const ghost = new THREE.Group(); layer.add(ghost);
  const prof = [[0.0, 1.0], [0.38, 0.95], [0.72, 0.74], [0.93, 0.38], [1.0, 0.0], [1.02, -0.7], [1.06, -1.4], [1.16, -2.0], [1.3, -2.6]];
  const lathe = new THREE.LatheGeometry(prof.map(([x, y]) => new THREE.Vector2(x, y)), 72);
  const ghostMat = new THREE.ShaderMaterial({ transparent: true, depthWrite: false, side: THREE.DoubleSide, toneMapped: false,
    uniforms: { uT: { value: 0 }, uFlash: { value: 0 }, uRim: { value: new THREE.Color(2.2, 0.9, 0.26) }, uBase: { value: new THREE.Color(0.26, 0.05, 0.012) } },
    vertexShader: GHOST_VS, fragmentShader: GHOST_FS });
  const ghostBody = new THREE.Mesh(lathe, ghostMat); ghost.add(ghostBody);
  const glow = radialTexture([[0, "rgba(255,255,255,1)"], [0.25, "rgba(255,190,110,0.8)"], [1, "rgba(255,60,10,0)"]]);
  const eyeMat = new THREE.SpriteMaterial({ map: glow, color: new THREE.Color(3.2, 1.9, 0.9), blending: THREE.AdditiveBlending, depthWrite: false, toneMapped: false, transparent: true });
  const eyes = [new THREE.Sprite(eyeMat), new THREE.Sprite(eyeMat)];
  const halo = new THREE.Sprite(new THREE.SpriteMaterial({ map: glow, color: new THREE.Color(1.5, 0.28, 0.06), blending: THREE.AdditiveBlending, depthWrite: false, toneMapped: false, transparent: true, opacity: 0.35 }));
  eyes.forEach((e) => ghost.add(e)); ghost.add(halo);
  const ghostRest = pxToLayer(GHOST_HEAD_PX[0], GHOST_HEAD_PX[1], GHOST_Z);
  const domeR = Math.abs(pxToLayer(GHOST_HEAD_PX[0] + GHOST_DOME_PX, GHOST_HEAD_PX[1], GHOST_Z).x - ghostRest.x);
  ghost.scale.setScalar(domeR * GHOST_SIZE);
  eyes[0].position.set(-0.30, 0.28, 0.9); eyes[1].position.set(0.30, 0.28, 0.9);
  eyes.forEach((e) => e.scale.setScalar(0.42)); halo.position.set(0, 0.2, 0.5); halo.scale.setScalar(2.3);
  ghost.position.copy(ghostRest);
  api.ghost = ghost; api.debug.ghostRest = ghostRest.clone(); api.debug.domeR = domeR;
  // The torn cloth ghost (src/cloth-ghost.js) replaces the procedural one once it loads
  // The lathe body stays as an invisible hit proxy for pickGhost.
  let cloth = null;
  loadClothGhost({ url: "assets/ghost/ghost-cloth.glb", dracoPath: "assets/draco/" }).then((w) => {
    cloth = w; ghost.add(w.root);
    ghostBody.visible = false; eyes.forEach((e) => (e.visible = false)); halo.visible = false;
  }).catch((e) => console.warn("cloth ghost failed to load, keeping the procedural ghost:", e));

  // pit glow a hot column behind the droid legs (poster x 770..940 y 650..785)
  const pitTex = radialTexture([[0, "rgba(255,245,225,1)"], [0.22, "rgba(255,190,110,0.85)"], [0.6, "rgba(255,80,20,0.3)"], [1, "rgba(255,40,0,0)"]]);
  const pitGlow = new THREE.Mesh(new THREE.PlaneGeometry(1, 1), new THREE.MeshBasicMaterial({ map: pitTex, color: new THREE.Color(3.6, 2.0, 1.1), transparent: true, depthWrite: false, blending: THREE.AdditiveBlending, toneMapped: false }));
  { const a = pxToLayer(855, 720, -0.6), b = pxToLayer(1010, 720, -0.6); pitGlow.position.copy(a); pitGlow.scale.set((b.x - a.x) * 1.8, (b.x - a.x) * 1.35, 1); layer.add(pitGlow); }

  /* Rocks and platform (placed relative to the floor top, y = 0) */
  const rocks = new THREE.Group(); group.add(rocks);
  const rockMat = new THREE.MeshStandardMaterial({ color: 0x0c0302, roughness: 0.7, metalness: 0.15, flatShading: true, envMapIntensity: 0.3 });
  const rr = rng(21);
  const rock = (x, z, s, sy) => {
    const g = new THREE.IcosahedronGeometry(1, 1), p = g.attributes.position, v = new THREE.Vector3();
    for (let i = 0; i < p.count; i++) { v.fromBufferAttribute(p, i); const k = 0.72 + rr() * 0.5; p.setXYZ(i, v.x * k, v.y * k * sy, v.z * k); }
    g.computeVertexNormals();
    const m = new THREE.Mesh(g, rockMat); m.position.set(x, s * sy * 0.35 - 0.02, z); m.scale.setScalar(s); m.rotation.y = rr() * 6; rocks.add(m);
  };
  [[-4.3, 3.6, 1.7, 0.55], [-2.6, 4.4, 1.1, 0.65], [-5.6, 2.8, 1.5, 0.6], [-1.6, 4.0, 0.7, 0.5], [-0.6, 4.7, 0.5, 0.6], [-6.3, 4.4, 1.8, 0.5],
   [4.4, 3.4, 1.9, 0.7], [2.8, 4.4, 1.2, 0.55], [5.9, 4.0, 1.6, 0.9], [1.7, 4.2, 0.6, 0.6], [3.9, 2.6, 1.0, 0.8], [0.4, 4.9, 0.45, 0.5]].forEach((a) => rock(...a));
  const slabMat = new THREE.MeshStandardMaterial({ color: 0x090201, roughness: 0.65, metalness: 0.25, envMapIntensity: 0.3 });
  [[-3.4, 3.0, 2.4, 0.3, 1.0], [3.3, 3.2, 2.8, 0.36, 1.1], [-0.6, 3.9, 2.0, 0.2, 0.8], [1.6, 3.5, 1.3, 0.22, 0.7]].forEach(([x, z, w, h, d]) => {
    const m = new THREE.Mesh(new THREE.BoxGeometry(w, h, d), slabMat); m.position.set(x, h / 2 - 0.02, z); m.rotation.y = (x * 0.17); rocks.add(m);
  });
  const platform = new THREE.Group(); platform.position.set(0.0, 0.0, 0.0); group.add(platform);
  const ringMat = new THREE.MeshStandardMaterial({ color: 0x050101, roughness: 0.55, metalness: 0.35, envMapIntensity: 0.4 });
  [[3.0, 2.45, 0.08, 0.0], [2.45, 1.95, 0.12, 0.08], [1.95, 1.4, 0.16, 0.2]].forEach(([r, ri, h, y]) => {
    const m = new THREE.Mesh(new THREE.CylinderGeometry(r, r * 1.02, h, 72, 1, true), ringMat); m.position.y = y + h / 2; platform.add(m);
    const top = new THREE.Mesh(new THREE.RingGeometry(ri, r, 72), ringMat); top.rotation.x = -Math.PI / 2; top.position.y = y + h + 0.001; platform.add(top);
  });
  const ringGlowMat = new THREE.MeshBasicMaterial({ color: new THREE.Color(1.7, 0.55, 0.1), toneMapped: false });
  const ringGlow = new THREE.Mesh(new THREE.TorusGeometry(1.68, 0.03, 8, 96), ringGlowMat); ringGlow.rotation.x = Math.PI / 2; ringGlow.position.y = 0.38; platform.add(ringGlow);
  const padGlow = new THREE.Mesh(new THREE.PlaneGeometry(6.5, 6.5), new THREE.MeshBasicMaterial({ map: radialTexture([[0, "rgba(255,140,60,0.12)"], [0.35, "rgba(255,60,10,0.04)"], [1, "rgba(255,30,0,0)"]]), transparent: true, depthWrite: false, blending: THREE.AdditiveBlending, toneMapped: false }));
  padGlow.rotation.x = -Math.PI / 2; padGlow.position.y = 0.05; platform.add(padGlow);

  /* Stone lettering */
  const stone = makeStoneTextures(512);
  const stoneMat = new THREE.MeshStandardMaterial({ map: stone.map, bumpMap: stone.bump, bumpScale: 2.2, emissiveMap: stone.emissive, emissive: new THREE.Color(0.34, 0.07, 0.018), roughness: 0.85, metalness: 0.05 });
  const shardMat = new THREE.MeshStandardMaterial({ map: stone.map, bumpMap: stone.bump, bumpScale: 1.5, emissiveMap: stone.emissive, emissive: new THREE.Color(0.32, 0.07, 0.018), roughness: 0.8, metalness: 0.05 });
  const glyphs = api.glyphs; let shards = null;
  const SHARDS_PER = 14;
  
  api.ready = new Promise((resolve, reject) => {
    new TTFLoader().load("assets/fonts/Anton-Regular.ttf", (json) => {
      const font = new Font(json), res = font.data.resolution, rs = rng(99);
      for (const row of ROWS) {
        // lay out one row in font units
        const items = []; let x = 0;
        for (const ch of row.text) {
          const gl = font.data.glyphs[ch] || font.data.glyphs[" "], adv = (gl ? gl.ha : res * 0.3) / res;
          if (ch !== " ") {
            const geo = new TextGeometry(ch, { font, size: 1, depth: 0.28, curveSegments: 5, bevelEnabled: true, bevelThickness: 0.025, bevelSize: 0.018, bevelSegments: 1 });
            geo.computeBoundingBox(); items.push({ ch, geo, x, bb: geo.boundingBox.clone() });
          }
          x += adv + 0.035;
        }
        const minX = Math.min(...items.map((i) => i.x + i.bb.min.x)), maxX = Math.max(...items.map((i) => i.x + i.bb.max.x));
        const minY = Math.min(...items.map((i) => i.bb.min.y)), maxY = Math.max(...items.map((i) => i.bb.max.y));
        const [x0, y0, x1, y1] = row.rect, p0 = pxToLayer(x0, y0, LETTER_Z), p1 = pxToLayer(x1, y1, LETTER_Z);
        const sx = (p1.x - p0.x) / (maxX - minX), sy = (p0.y - p1.y) / (maxY - minY);
        for (const it of items) {
          const c = it.bb.getCenter(new THREE.Vector3());
          it.geo.translate(-c.x, -c.y, -c.z);
          const uv = it.geo.attributes.uv, ox = rs(), oy = rs();     // every glyph gets its own crack pattern
          for (let i = 0; i < uv.count; i++) uv.setXY(i, uv.getX(i) * 1.15 + ox, uv.getY(i) * 1.15 + oy);
          const m = new THREE.Mesh(it.geo, stoneMat);
          m.scale.set(sx, sy, sx * 0.9);
          m.position.set(p0.x + (it.x + c.x - minX) * sx, p0.y - (maxY - c.y) * sy, LETTER_Z);
          layer.add(m);
          const size = new THREE.Vector3((it.bb.max.x - it.bb.min.x) * sx, (it.bb.max.y - it.bb.min.y) * sy, 0.3);
          glyphs.push({ mesh: m, home: m.position.clone(), size, ch: it.ch, u: 0, target: 0, landMix: 0, delay: 0, manual: 0, t0: 0 });
        }
      }
      // shards pieces of every glyph
      const inst = new THREE.InstancedMesh(new THREE.BoxGeometry(1, 1, 1), shardMat, glyphs.length * SHARDS_PER);
      inst.frustumCulled = false; inst.instanceMatrix.setUsage(THREE.DynamicDrawUsage); layer.add(inst);
      const sr = rng(1234), data = [];
      glyphs.forEach((g, gi) => {
        for (let k = 0; k < SHARDS_PER; k++) {
          const home = new THREE.Vector3(g.home.x + (sr() - 0.5) * g.size.x * 0.9, g.home.y + (sr() - 0.5) * g.size.y * 0.9, g.home.z + (sr() - 0.5) * 0.1);
          const s = (0.06 + sr() * 0.13) * 1.5;           // layer sits ~1.5x further away than the frame centre
          // where it lands on the floor in front of the droid (world) expressed in layer space
          const land = worldToLayer(new THREE.Vector3(THREE.MathUtils.clamp(home.x * 0.85 + (sr() - 0.5) * 2.4, -4.6, 4.6), 0.05 + s * 0.3, 0.8 + sr() * 2.9));
          data.push({ gi, home, land, s: new THREE.Vector3(s * (0.8 + sr()), s * (0.6 + sr() * 0.8), s * (0.5 + sr() * 0.6)), seed: sr(), seed2: sr(), seed3: sr(),
            rot0: new THREE.Euler(sr() * 6, sr() * 6, sr() * 6), spin: new THREE.Vector3(sr() - 0.5, sr() - 0.5, sr() - 0.5).multiplyScalar(5) });
          inst.setColorAt(gi * SHARDS_PER + k, new THREE.Color().setScalar(0.55 + sr() * 0.7));
        }
      });
      shards = { inst, data }; api.debug.shards = shards;
      resolve(api);
    }, undefined, reject);
  });

  /* state update */
  const dummy = new THREE.Object3D(), tmpE = new THREE.Euler(), tmpV = new THREE.Vector3();
  const gs = { x: ghostRest.x, y: ghostRest.y, vx: 0, vy: 0, tx: ghostRest.x, ty: ghostRest.y, flash: 0, pulse: 0 };
  const proxR = { x: 1.9, y: 2.6 };            // the poster breaks IL OF in row 2 and T OF in row 3 around the ghost and part of row 1

  function dampTo(s, key, target, smoothTime, maxSpeed, dt) {          // same capped critically damped spring as the droid head
    if (dt <= 0) return;
    const vk = "v" + key, om = 2 / smoothTime, x = om * dt, e = 1 / (1 + x + 0.48 * x * x + 0.235 * x * x * x);
    const cur = s[key], mc = maxSpeed * smoothTime, ch = THREE.MathUtils.clamp(cur - target, -mc, mc), tmp = (s[vk] + om * ch) * dt;
    s[vk] = (s[vk] - om * tmp) * e; let out = cur - ch + (ch + tmp) * e;
    if ((target - cur > 0) === (out > target)) { out = target; s[vk] = 0; }
    s[key] = out;
  }

  const ray = new THREE.Raycaster(), ndc = new THREE.Vector2();
  api.pointerToGhostTarget = (nx, ny) => {                 // pointer (NDC) point on the ghost layer plane (layer space)
    const dist = FRAME.dist - GHOST_Z, hh = dist * Math.tan(THREE.MathUtils.degToRad(camera.fov / 2)), hw = hh * camera.aspect;
    return new THREE.Vector3(nx * hw, ny * hh, GHOST_Z);
  };

  api.setShatter = (on, now, origin = ghost.position) => {
    api.shattered = on;
    glyphs.forEach((g) => {
      const d = Math.hypot(g.home.x - origin.x, g.home.y - origin.y);
      g.delay = d * 0.07 + Math.random() * 0.12; g.t0 = now; g.manual = on ? 1 : 0; g.target = on ? 1 : 0; g.landMix = on ? 1 : g.landMix;
    });
  };
  api.introAssemble = (now) => {                           // start as rubble on the floor then gather into letters
    glyphs.forEach((g) => { g.u = 1; g.landMix = 1; g.manual = 0; });
    api.setShatter(false, now, ghost.position);
    glyphs.forEach((g) => { g.landMix = 1; });
  };
  // jump straight to the resting state (letters near the ghost already broken the rest whole) used for ?still captures
  // and for reduced motion where nothing should animate in
  api.settle = () => {
    glyphs.forEach((g) => {
      const d = Math.hypot((g.home.x - ghost.position.x) / proxR.x, (g.home.y - ghost.position.y) / proxR.y);
      g.u = g.target = d < 1 ? 1 : 0; g.landMix = 0; g.manual = 0; g.mesh.visible = g.u < 0.04;
    });
  };
  api.pulse = (k = 1) => { gs.pulse = Math.max(gs.pulse, k); gs.flash = Math.max(gs.flash, k); };
  api.pickGhost = (nx, ny) => { ray.setFromCamera(ndc.set(nx, ny), camera); return ray.intersectObject(ghostBody, false).length > 0; };
  api.pickGlyph = (nx, ny) => {
    ray.setFromCamera(ndc.set(nx, ny), camera);
    const vis = glyphs.filter((g) => g.mesh.visible); const hit = ray.intersectObjects(vis.map((g) => g.mesh), false)[0];
    return hit ? vis.find((g) => g.mesh === hit.object) : null;
  };
  api.breakGlyph = (g, now) => {                           // click on a letter it and its neighbours burst and lie as rubble
    glyphs.forEach((o) => {
      const d = Math.hypot(o.home.x - g.home.x, o.home.y - g.home.y);
      if (d < 0.62) { o.delay = d * 0.12; o.t0 = now; o.target = 1; o.manual = 1; o.landMix = 1; o.autoHeal = now + 9 + Math.random() * 3; }
    });
  };

  api.setActive = (on) => { group.visible = on; };
  api.resize = (w, h) => {
    const aspect = w / h, ref169 = POSTER.w / POSTER.h;
    camera.aspect = aspect;
    const baseHalfH = Math.tan(THREE.MathUtils.degToRad(FRAME.fov / 2));
    // keep the poster horizontal coverage on narrow screens (fov grows capped at 84 degrees so tall phones show
    // nearly all three rows of letters without fisheye stretching) never crop on wide screens
    // On portrait screens show only the middle ~74% of the poster width (the lettering spans 18%..83%) so the
    // scene fills more of a tall phone instead of sitting in a thin band with black above and below
    const keep = aspect >= 1 ? 1 : THREE.MathUtils.lerp(0.74, 1, THREE.MathUtils.clamp((aspect - 0.45) / 0.55, 0, 1));
    const tanHalf = aspect >= ref169 ? baseHalfH : (baseHalfH * ref169 * keep) / aspect;
    camera.fov = THREE.MathUtils.radToDeg(2 * Math.atan(Math.min(tanHalf, Math.tan(THREE.MathUtils.degToRad(42)))));
    camera.updateProjectionMatrix();
    backGlow.scale.y = THREE.MathUtils.clamp(0.75 / aspect, 1, 2.2);
    if (gas) {   // tall screens grow the gas upward so the sky above the letters is not an empty black band
      const sy = THREE.MathUtils.clamp(0.9 / aspect, 1, 2.4);
      gas.mesh.scale.y = sy;
      gas.mesh.position.y = -0.6 + (sy - 1) * gas.baseH * 0.32;
    }   // tall screens stretch the red back glow so there is no black band above the letters
    emberMat.uniforms.uPx.value = Math.min(h, (w / POSTER.w) * POSTER.h) * 0.11;   // ember size follows the poster shaped part of the frame not the full height of a phone
  };
  api.resize(POSTER.w, POSTER.h);

  api.update = ({ dt, now, pointer, hasPointer, still = false }) => {
    if (!group.visible) return;
    // camera poster framing gentle breathing pointer parallax
    const px = hasPointer ? pointer.x : 0, py = hasPointer ? pointer.y : 0;
    camera.position.copy(FRAME.target).add(new THREE.Vector3(0, Math.sin(FRAME.elev), Math.cos(FRAME.elev)).multiplyScalar(FRAME.dist));
    if (!still) { camera.position.x += px * 0.32 + Math.sin(now * 0.21) * 0.05; camera.position.y += py * 0.1 + Math.sin(now * 0.17) * 0.03; }
    camera.lookAt(FRAME.target); camera.updateMatrixWorld(true);

    // ghost floats to the pointer at a capped speed idles in a slow figure of eight
    let tx = ghostRest.x + (still ? 0 : Math.sin(now * 0.31) * 0.55), ty = ghostRest.y + (still ? 0 : Math.sin(now * 0.47) * 0.12);
    if (hasPointer && !still) {
      const w = api.pointerToGhostTarget(pointer.x, pointer.y);
      tx = THREE.MathUtils.clamp(w.x, -3.6, 3.6); ty = THREE.MathUtils.clamp(ghostRest.y + w.y * 0.32, ghostRest.y - 0.7, ghostRest.y + 0.8);
    }
    gs.tx = tx; gs.ty = ty;
    dampTo(gs, "x", gs.tx, 0.55, 1.6, dt); dampTo(gs, "y", gs.ty, 0.55, 1.2, dt);   // peak speed is ~2x this figure about 3 units/s across the screen
    ghost.position.set(gs.x, gs.y + Math.sin(now * 1.3) * 0.045, GHOST_Z);
    ghost.rotation.z = -gs.vx * 0.06; ghost.rotation.x = gs.vy * 0.04;
    gs.flash = Math.max(0, gs.flash - dt * 1.5); gs.pulse = Math.max(0, gs.pulse - dt * 1.2);
    ghostMat.uniforms.uT.value = now; ghostMat.uniforms.uFlash.value = gs.flash;
    if (cloth) cloth.update(now, gs.flash, 0, gs.vx / ghost.scale.x, gs.vy / ghost.scale.y, dt);
    ghostLight.position.set(ghost.position.x, ghost.position.y + 0.1, ghost.position.z + 1.4);
    ghostLight.intensity = 14 * (0.92 + 0.08 * Math.sin(now * 7.3) + gs.flash * 1.4);
    eyes.forEach((e, i) => e.scale.setScalar(0.42 * (0.9 + 0.1 * Math.sin(now * 2.3 + i)) * (1 + gs.flash * 0.6)));

    hazes.forEach((m) => { m.material.uniforms.uT.value = now; m.material.uniforms.uPulse.value = gs.pulse * 0.4; });
    if (gas) gas.update({ now, dt, pointer, hasPointer, pulse: gs.pulse * 0.6, still });
    backGlow.position.x = 0.1 + ghost.position.x * 0.25;
    emberMat.uniforms.uT.value = now; emberMat.uniforms.uPulse.value = gs.pulse;
    ringGlowMat.color.setRGB(1.7 + gs.pulse * 2, 0.55 + gs.pulse, 0.1);

    if (!shards) return;
    if (still && !api._settled) { api._settled = true; api.settle(); }
    // proximity letters near the ghost break they heal when it moves on
    for (const g of glyphs) {
      if (g.autoHeal && now > g.autoHeal) { g.manual = 0; g.autoHeal = 0; g.target = 0; g.delay = Math.random() * 0.3; g.t0 = now; }
      if (!api.shattered && !g.manual) {
        const d = Math.hypot((g.home.x - ghost.position.x) / proxR.x, (g.home.y - ghost.position.y) / proxR.y);
        let want = d < 1 ? 1 : d > 1.3 ? 0 : g.target;
        if (g.landMix > 0.5) want = 0;                       // rubble on the floor gathers back before the ghost can break it again
        if (want !== g.target) { g.target = want; g.t0 = now; g.delay = 0; }
        if (g.u < 0.01) g.landMix = 0;
      }
      const active = now >= g.t0 + g.delay;
      const speed = g.target > g.u ? (g.landMix > 0.5 ? 1.35 : 2.2) : 0.9;
      if (active) g.u += Math.sign(g.target - g.u) * Math.min(Math.abs(g.target - g.u), dt * speed);
      g.mesh.visible = g.u < 0.04;
    }
    const { inst, data } = shards, gh = ghost.position;
    for (let i = 0; i < data.length; i++) {
      const s = data[i], g = glyphs[s.gi], u = g.u;
      if (u < 0.002) { dummy.scale.setScalar(0); dummy.updateMatrix(); inst.setMatrixAt(i, dummy.matrix); continue; }
      const e = smooth01(Math.min(1, u * 1.15));
      // float target a drifting debris cloud around the ghost land target rubble on the floor in front of the droid
      const dx = s.home.x - gh.x, dy = s.home.y - gh.y, dl = Math.hypot(dx, dy) + 1e-4, m = g.landMix, L = s.land;
      const fx = s.home.x + (dx / dl) * (0.4 + s.seed * 1.4) + Math.sin(now * (0.4 + s.seed) + s.seed2 * 9) * 0.1;
      const fy = s.home.y + (dy / dl) * (0.3 + s.seed2 * 1.1) + Math.sin(now * (0.5 + s.seed2) + s.seed3 * 9) * 0.12;
      const fz = s.home.z + (s.seed3 - 0.35) * 2.6;
      const x = s.home.x + (THREE.MathUtils.lerp(fx, L.x, m) - s.home.x) * e;
      const y = s.home.y + (THREE.MathUtils.lerp(fy, L.y, m) - s.home.y) * e + Math.sin(Math.PI * e) * (0.8 + s.seed * 1.8) * m;
      const zf = s.home.z + (THREE.MathUtils.lerp(fz, L.z, m) - s.home.z) * e;
      dummy.position.set(x, y, zf);
      const spin = (1 - m * smooth01(Math.min(1, u * 1.3))) * e;       // rubble stops tumbling once it lands
      dummy.rotation.set(s.rot0.x + s.spin.x * spin * 2.0, s.rot0.y + s.spin.y * spin * 2.0, s.rot0.z + s.spin.z * spin * 2.0);
      dummy.scale.copy(s.s).multiplyScalar(Math.min(1, e * 3));
      dummy.updateMatrix(); inst.setMatrixAt(i, dummy.matrix);
    }
    inst.instanceMatrix.needsUpdate = true;
    if (inst.instanceColor) inst.instanceColor.needsUpdate = true;
  };

  api.dispose = () => { group.traverse((o) => { o.geometry && o.geometry.dispose(); }); };
  return api;
}
