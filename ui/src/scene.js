import * as THREE from "three";
import { EffectComposer } from "three/examples/jsm/postprocessing/EffectComposer.js";
import { RenderPass } from "three/examples/jsm/postprocessing/RenderPass.js";
import { UnrealBloomPass } from "three/examples/jsm/postprocessing/UnrealBloomPass.js";
import { ShaderPass } from "three/examples/jsm/postprocessing/ShaderPass.js";
import { OutputPass } from "three/examples/jsm/postprocessing/OutputPass.js";
import { RectAreaLightUniformsLib } from "three/examples/jsm/lights/RectAreaLightUniformsLib.js";
import { toCreasedNormals } from "three/examples/jsm/utils/BufferGeometryUtils.js";
import { createCrimson, CRIMSON_ROBOT } from "./crimson.js";

/*
   NeatBox hero data extracted from the Blender file (23.blend)
   (meshes hierarchy materials lights camera animation curves) and
   re rendered in real time. Blender is Z up and Three is Y up. Everything
   lives under a root group rotated minus 90 degrees about X
*/

const FPS = 30;
const VIEW_H = 2.76, VIEW_Y = 0.0; // ortho frame height (scene units) and vertical offset
const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;
// ?still freezes idle sway and parallax so the scene holds the poster pose (used by tools/fingerprint.py captures)
const STILL = /[?&]still\b/.test(location.search);
// Light scene palette ("warm porcelain" + "soft coral & champagne") floor env/shadow tint
// trace tube body (champagne) trace glow pit wall glow (soft coral) (sRGB hex)
const LIGHT_PALETTE = { floor: "#EFEAE5", shadow: "#DCC8BC", trace: "#C9A66B", glow: "#E07A4A", pit: "#EBA99A" };
const TUNE = { crimsonEnv: 0.3, crimsonExposure: 1.0, crimsonBloom: 0.3, crimsonGlow: 3.8, lightGlow: 1.6, lightEnv: 0.3, lightExposure: 0.95, fill: 4.0, area: 5.0, point: 0.004, env: 4.0, exposure: 1.0, lineEmit: 4.0 }; // Blender units three (tuned by eye)

function fail(reason) {
  console.warn("[scene] unavailable:", reason);
  window.dispatchEvent(new CustomEvent("scene-fail"));
}

/* Helpers */
function b64ToBuffer(s) {
  const bin = atob(s);
  const u8 = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
  return u8.buffer;
}
const col = (c, k = 1) => new THREE.Color(c[0] * k, c[1] * k, c[2] * k);

/* Animation curves (Blender bezier / linear / constant) */
function evalCurve(keys, frame) {
  if (!keys.length) return 0;
  if (frame <= keys[0].co[0]) return keys[0].co[1];
  const last = keys[keys.length - 1];
  if (frame >= last.co[0]) return last.co[1];
  let i = 0;
  while (i < keys.length - 2 && frame > keys[i + 1].co[0]) i++;
  const a = keys[i], b = keys[i + 1];
  if (a.ipo === 0) return a.co[1];
  if (a.ipo === 1) {
    const t = (frame - a.co[0]) / (b.co[0] - a.co[0]);
    return a.co[1] + (b.co[1] - a.co[1]) * t;
  }
  // bezier clamp handles x into [a.x b.x] like Blender
  const x0 = a.co[0], x3 = b.co[0];
  const len = x3 - x0;
  let x1 = a.hr[0], x2 = b.hl[0];
  const sc = Math.max(1, (x1 - x0 + (x3 - x2)) / len);
  if (sc > 1) { x1 = x0 + (x1 - x0) / sc; x2 = x3 - (x3 - x2) / sc; }
  let lo = 0, hi = 1, t = 0.5;
  for (let n = 0; n < 30; n++) {
    t = (lo + hi) / 2;
    const u = 1 - t;
    const x = u * u * u * x0 + 3 * u * u * t * x1 + 3 * u * t * t * x2 + t * t * t * x3;
    if (x < frame) lo = t; else hi = t;
  }
  const u = 1 - t;
  return u * u * u * a.co[1] + 3 * u * u * t * a.hr[1] + 3 * u * t * t * b.hl[1] + t * t * t * b.co[1];
}
const curveValue = (action, path, idx, frame, fallback) => {
  if (!action) return fallback;
  const c = action.find((x) => x.path === path && x.idx === idx);
  return c ? evalCurve(c.keys, frame) : fallback;
};

/* 4D Voronoi (F1 euclidean Color output) */
function h32(a, b, c, d, s) {
  let h = (a * 374761393 + b * 668265263 + c * 2147483647 + d * 1274126177 + s * 1103515245) | 0;
  h = Math.imul(h ^ (h >>> 13), 1274126177);
  h ^= h >>> 16;
  return (h >>> 0) / 4294967296;
}
function voronoiLuma(px, py, pz, pw) {
  const cx = Math.floor(px), cy = Math.floor(py), cz = Math.floor(pz), cw = Math.floor(pw);
  const fx = px - cx, fy = py - cy, fz = pz - cz, fw = pw - cw;
  let best = 1e9, bx = 0, by = 0, bz = 0, bw = 0;
  for (let i = -1; i <= 1; i++) for (let j = -1; j <= 1; j++) for (let k = -1; k <= 1; k++) for (let l = -1; l <= 1; l++) {
    const X = cx + i, Y = cy + j, Z = cz + k, W = cw + l;
    const dx = i + h32(X, Y, Z, W, 1) - fx, dy = j + h32(X, Y, Z, W, 2) - fy, dz = k + h32(X, Y, Z, W, 3) - fz, dw = l + h32(X, Y, Z, W, 4) - fw;
    const d = dx * dx + dy * dy + dz * dz + dw * dw;
    if (d < best) { best = d; bx = X; by = Y; bz = Z; bw = W; }
  }
  const r = h32(bx, by, bz, bw, 11), g = h32(bx, by, bz, bw, 12), b = h32(bx, by, bz, bw, 13);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

/* Geometry Nodes lines (rebuilt from the node tree) */
const LINE_COUNT = 16, LINE_PTS = 20, TUBE_SIDES = 6, TUBE_R = 0.01, EDGE = 0.64;
class Lines {
  constructor(kind, material) {
    this.kind = kind; // 1 = horizontal outward lines, 2 = vertical lines hanging into the pit
    this.mesh = new THREE.Mesh(new THREE.BufferGeometry(), material);
    this.mesh.frustumCulled = false;
    const nPoly = LINE_COUNT * 2, nPts = nPoly * LINE_PTS;
    this.nPoly = nPoly;
    this.pos = new Float32Array(nPts * TUBE_SIDES * 3);
    this.nor = new Float32Array(nPts * TUBE_SIDES * 3);
    this.gen = new Float32Array(nPts * TUBE_SIDES * 3);
    const idx = [];
    for (let p = 0; p < nPoly; p++) for (let j = 0; j < LINE_PTS - 1; j++) for (let s = 0; s < TUBE_SIDES; s++) {
      const a = (p * LINE_PTS + j) * TUBE_SIDES, b = (p * LINE_PTS + j + 1) * TUBE_SIDES, s2 = (s + 1) % TUBE_SIDES;
      idx.push(a + s, b + s, b + s2, a + s, b + s2, a + s2);
    }
    const g = this.mesh.geometry;
    g.setIndex(idx);
    g.setAttribute("position", new THREE.BufferAttribute(this.pos, 3));
    g.setAttribute("normal", new THREE.BufferAttribute(this.nor, 3));
    g.setAttribute("aGen", new THREE.BufferAttribute(this.gen, 3));
    this.lastGrow = -1;
  }
  build(grow) {
    if (grow === this.lastGrow) return;
    this.lastGrow = grow;
    const L = this.kind === 1 ? 3.8 * grow : 3.8;
    const pts = [];
    for (let side = 0; side < 2; side++) for (let i = 0; i < LINE_COUNT; i++) {
      const y0 = -EDGE + (1.28 * i) / (LINE_COUNT - 1);
      const poly = [];
      for (let j = 0; j < LINE_PTS; j++) {
        const t = j / (LINE_PTS - 1), d = t * t * L; // quadratic bezier with P0 = P1
        let x = -EDGE, y = y0, z = 0;
        if (this.kind === 1) x = -EDGE - d; else z = -d;
        z += voronoiLuma(x * 0.64, y * 0.64, z * 0.64, 1.34 * 0.64);
        poly.push(side === 0 ? [x, y, z] : [-x, -y, z]);
      }
      pts.push(poly);
    }
    let mn = [1e9, 1e9, 1e9], mx = [-1e9, -1e9, -1e9];
    const T = new THREE.Vector3(), N = new THREE.Vector3(), B = new THREE.Vector3(), up = new THREE.Vector3(0, 0, 1);
    pts.forEach((poly, p) => {
      for (let j = 0; j < LINE_PTS; j++) {
        const a = poly[Math.max(0, j - 1)], b = poly[Math.min(LINE_PTS - 1, j + 1)];
        T.set(b[0] - a[0], b[1] - a[1], b[2] - a[2]).normalize();
        N.crossVectors(T, up);
        if (N.lengthSq() < 1e-6) N.set(1, 0, 0);
        N.normalize();
        B.crossVectors(T, N).normalize();
        for (let s = 0; s < TUBE_SIDES; s++) {
          const ang = (s / TUBE_SIDES) * Math.PI * 2, c = Math.cos(ang), sn = Math.sin(ang);
          const nx = N.x * c + B.x * sn, ny = N.y * c + B.y * sn, nz = N.z * c + B.z * sn;
          const k = ((p * LINE_PTS + j) * TUBE_SIDES + s) * 3;
          const X = poly[j][0] + nx * TUBE_R, Y = poly[j][1] + ny * TUBE_R, Z = poly[j][2] + nz * TUBE_R;
          this.pos[k] = X; this.pos[k + 1] = Y; this.pos[k + 2] = Z;
          this.nor[k] = nx; this.nor[k + 1] = ny; this.nor[k + 2] = nz;
          if (X < mn[0]) mn[0] = X; if (Y < mn[1]) mn[1] = Y; if (Z < mn[2]) mn[2] = Z;
          if (X > mx[0]) mx[0] = X; if (Y > mx[1]) mx[1] = Y; if (Z > mx[2]) mx[2] = Z;
        }
      }
    });
    // "Generated" texture coordinates = normalised bounding box (like Blender)
    const sx = mx[0] - mn[0] || 1, sy = mx[1] - mn[1] || 1, sz = mx[2] - mn[2] || 1;
    for (let k = 0; k < this.pos.length; k += 3) {
      this.gen[k] = (this.pos[k] - mn[0]) / sx; this.gen[k + 1] = (this.pos[k + 1] - mn[1]) / sy; this.gen[k + 2] = (this.pos[k + 2] - mn[2]) / sz;
    }
    const g = this.mesh.geometry;
    g.attributes.position.needsUpdate = true; g.attributes.normal.needsUpdate = true; g.attributes.aGen.needsUpdate = true;
  }
}

/* Materials */
const WAVE_GLSL = /* glsl */ `
  float hsh(vec3 p){ p = fract(p*0.3183099 + 0.1); p *= 17.0; return fract(p.x*p.y*p.z*(p.x+p.y+p.z)); }
  float vnoise(vec3 x){ vec3 i=floor(x), f=fract(x); f=f*f*(3.0-2.0*f);
    return mix(mix(mix(hsh(i),hsh(i+vec3(1,0,0)),f.x),mix(hsh(i+vec3(0,1,0)),hsh(i+vec3(1,1,0)),f.x),f.y),
               mix(mix(hsh(i+vec3(0,0,1)),hsh(i+vec3(1,0,1)),f.x),mix(hsh(i+vec3(0,1,1)),hsh(i+vec3(1,1,1)),f.x),f.y),f.z); }
  float fbm2(vec3 p){ float a=1.0, s=0.0, n=0.0; for(int i=0;i<3;i++){ s+=vnoise(p)*a; n+=a; a*=0.5; p*=2.0; } return s/n; }
  float waveTex(vec3 co, vec3 loc){
    vec3 p = (co + loc) * 2.3;
    float n = p.x * uFreq;
    n += 7.3 * (fbm2(p * 1.0) * 2.0 - 1.0);
    return 0.5 + 0.5 * sin(n - 1.5707963);
  }`;

function makeLinesMaterial(light, crimson = false) {
  const mat = new THREE.MeshPhysicalMaterial({
    // no clearcoat three clearcoat layer attenuates emission which hid the orange bands
    color: light ? LIGHT_PALETTE.trace : "#030303", metalness: 0.0, roughness: light ? 0.12 : 0.06, specularIntensity: 1,
    envMapIntensity: light ? 1.0 : 1.6, transparent: false,
  });
  mat.userData.uLoc = { value: new THREE.Vector3() };
  mat.userData.uDbg = { value: 0 };
  mat.userData.uBoost = { value: 0 };
  mat.userData.uTh = { value: crimson ? 0.38 : 0.67 };     // lower threshold = longer glowing streaks
  mat.userData.uFreq = { value: crimson ? 6.0 : 20.0 };   // crimson long glowing streaks along the wires as in the poster
  // dark Blender ColorRamp orange (linear) x emission strength 4 light deeper orange lower strength so it reads on a pale floor
  mat.userData.uGlowCol = { value: light ? new THREE.Color(LIGHT_PALETTE.glow) : crimson ? new THREE.Color().setRGB(1.0, 0.27, 0.045) : new THREE.Color().setRGB(0.761, 0.27, 0.061) };
  mat.userData.uGlowK = { value: light ? TUNE.lightGlow : crimson ? TUNE.crimsonGlow : 4.0 };
  mat.onBeforeCompile = (sh) => {
    sh.uniforms.uLoc = mat.userData.uLoc;
    sh.uniforms.uDbg = mat.userData.uDbg;
    sh.uniforms.uBoost = mat.userData.uBoost;
    sh.uniforms.uGlowCol = mat.userData.uGlowCol;
    sh.uniforms.uGlowK = mat.userData.uGlowK;
    sh.uniforms.uFreq = mat.userData.uFreq;
    sh.uniforms.uTh = mat.userData.uTh;
    sh.vertexShader = sh.vertexShader
      .replace("#include <common>", "#include <common>\nattribute vec3 aGen; varying vec3 vGen;")
      .replace("#include <begin_vertex>", "#include <begin_vertex>\nvGen = aGen;");
    sh.fragmentShader = sh.fragmentShader
      .replace("#include <common>", `#include <common>\nvarying vec3 vGen; uniform vec3 uLoc; uniform float uDbg; uniform float uBoost; uniform vec3 uGlowCol; uniform float uGlowK; uniform float uFreq; uniform float uTh;\n${WAVE_GLSL}`)
      .replace("#include <emissivemap_fragment>", `#include <emissivemap_fragment>
        { float w = waveTex(vGen, uLoc);
          float th = uTh - 0.14 * uBoost;
          float r = clamp((w - th) / (1.0 - th), 0.0, 1.0) * (1.0 + 0.7 * uBoost);
          totalEmissiveRadiance += (uDbg > 1.5 ? vGen : uDbg > 0.5 ? vec3(w) : uGlowCol * r * uGlowK); }`);
  };
  return mat;
}

function makeMaterial(info) {
  switch (info.kind) {
    case "glass":
      return new THREE.MeshPhysicalMaterial({ color: col(info.color), roughness: 0.0, metalness: 0.0, ior: 2.3, clearcoat: 1, clearcoatRoughness: 0, envMapIntensity: 1.6 });
    case "emission":
      return new THREE.MeshBasicMaterial({ color: col(info.color, info.strength) });
    default: {
      const m = new THREE.MeshPhysicalMaterial({
        color: col(info.color), metalness: info.metallic, roughness: info.roughness, ior: Math.min(info.ior || 1.5, 2.3),
        emissive: col(info.emission), emissiveIntensity: info.emissionStrength || 0,
      });
      return m;
    }
  }
}

// Crimson floor detail cellular cracks (distance to the nearest cell border) filled with lava scorched rings
// around the platform and faint ember specks. Only on the ground outside the pit (y close to 0 radius > 3).
const CRIMSON_FLOOR_TIME = { value: 0 };
const FLOOR_CRACKS = /* glsl */ `
  vec2 h22(vec2 p){ p = vec2(dot(p, vec2(127.1, 311.7)), dot(p, vec2(269.5, 183.3))); return fract(sin(p) * 43758.5453); }
  float fn2(vec2 p){ vec2 i = floor(p), f = fract(p); f = f*f*(3.0-2.0*f);
    float a = h22(i).x, b = h22(i+vec2(1,0)).x, c = h22(i+vec2(0,1)).x, d = h22(i+vec2(1,1)).x;
    return mix(mix(a,b,f.x), mix(c,d,f.x), f.y); }
  float cellEdge(vec2 p){                       // 0 on a crack, grows toward cell centres
    vec2 i = floor(p), f = fract(p); float d1 = 8.0, d2 = 8.0;
    for (int y = -1; y <= 1; y++) for (int x = -1; x <= 1; x++) {
      vec2 g = vec2(float(x), float(y)), o = h22(i + g); float d = length(g + o - f);
      if (d < d1) { d2 = d1; d1 = d; } else if (d < d2) d2 = d; }
    return d2 - d1; }
  vec3 floorGlow(vec3 w){
    float r = length(w.xz);
    float ground = 1.0 - smoothstep(-0.05, 0.02, abs(w.y));             // flat ground only, not the pit walls
    float outside = smoothstep(2.9, 3.4, r) * (1.0 - smoothstep(9.0, 14.0, r));
    vec2 q = w.xz * 0.55 + vec2(fn2(w.xz * 0.7), fn2(w.xz * 0.7 + 4.1)) * 0.6;   // warped, so the cells look like broken stone
    float e = cellEdge(q);
    float crack = 1.0 - smoothstep(0.0, 0.09, e);
    float fine = 1.0 - smoothstep(0.0, 0.05, cellEdge(q * 2.7 + 3.0));
    float heat = 0.55 + 0.45 * sin(uTime * 0.8 + fn2(w.xz * 0.4) * 6.283);   // slow breathing of the lava
    float nearPit = 1.0 - smoothstep(3.2, 9.0, r);                         // hottest next to the platform
    float k = (crack * (0.35 + 0.65 * nearPit) + fine * 0.25 * nearPit) * heat * (0.35 + 0.65 * smoothstep(0.2, 0.6, fn2(w.xz * 0.35 + 2.0)));
    vec3 lava = mix(vec3(0.9, 0.08, 0.01), vec3(1.6, 0.5, 0.08), crack * nearPit);
    float ring = exp(-pow((r - 3.35) * 2.6, 2.0)) * 0.12;                 // scorched glow hugging the platform rim
    float specks = step(0.985, h22(floor(w.xz * 9.0)).x) * (0.5 + 0.5 * sin(uTime * 2.0 + h22(floor(w.xz * 9.0)).y * 30.0)) * nearPit;
    return (lava * k * 4.0 + vec3(0.8, 0.07, 0.01) * ring * 3.0 + vec3(1.4, 0.4, 0.06) * specks * 0.6) * ground * outside;
  }`;

// Cycles look dev compensation three has no GI so a few materials get extra help
function tuneMaterial(name, m) {
  if (name === "body") { // dark floor warm sheen from the orange area light
    m.color.setRGB(0.028, 0.018, 0.012); m.metalness = 0.35; m.roughness = 0.42;
  }
  if (name === "dark metal@crimson") { m.color.setRGB(0.012, 0.008, 0.008); m.metalness = 0.9; m.roughness = 0.2; m.envMapIntensity = 3.0; }
  if (name === "body@crimson") {
    m.color.setRGB(0.012, 0.003, 0.0025); m.metalness = 0.35; m.roughness = 0.5; m.envMapIntensity = 0.5;
    // the floor fades out behind the pit so the lettering layers behind it stay visible (a real floor would cover them at this camera angle)
    m.transparent = true; m.depthWrite = false;
    m.onBeforeCompile = (sh) => {
      sh.uniforms.uTime = CRIMSON_FLOOR_TIME;
      sh.vertexShader = sh.vertexShader.replace("#include <common>", "#include <common>\nvarying float vWZ; varying vec3 vFW;")
        .replace("#include <worldpos_vertex>", "#include <worldpos_vertex>\nvFW = (modelMatrix * vec4(transformed, 1.0)).xyz; vWZ = vFW.z;");
      sh.fragmentShader = sh.fragmentShader.replace("#include <common>", "#include <common>\nvarying float vWZ; varying vec3 vFW; uniform float uTime;\n" + FLOOR_CRACKS)
        // the ground around the platform wet scorched stone with glowing lava fissures that pulse slowly
        .replace("#include <roughnessmap_fragment>", "#include <roughnessmap_fragment>\nroughnessFactor = mix(0.22, 0.7, fn2(vFW.xz * 1.1));")
        .replace("#include <emissivemap_fragment>", "#include <emissivemap_fragment>\ntotalEmissiveRadiance += floorGlow(vFW);")
        .replace("#include <dithering_fragment>", "#include <dithering_fragment>\ngl_FragColor.a *= smoothstep(-1.7, -0.35, vWZ);");
    };
  }
  if (name === "body white") { m.color.set(LIGHT_PALETTE.floor); m.roughness = 0.32; m.metalness = 0.05; }
  if (name === "in" || name === "in 2" || name === "in@light" || name === "in@crimson") { // pit walls glow fed by the light under the pit (bounce light in Cycles)
    const glow = name === "in@light" ? new THREE.Color(LIGHT_PALETTE.pit)
      : name === "in@crimson" ? new THREE.Color(1.0, 0.36, 0.09)
      : name === "in" ? new THREE.Color(0.77, 0.33, 0.72) : new THREE.Color(0.23, 0.74, 0.84);
    if (name === "in@light") m.color.set(LIGHT_PALETTE.pit); // base colour in the .blend is pink violet
    if (name === "in@crimson") m.color.set("#6a1a10");
    m.userData.uGlow = { value: 1 };
    m.onBeforeCompile = (sh) => {
      sh.uniforms.uGlowCol = { value: glow };
      sh.uniforms.uGlow = m.userData.uGlow;
      sh.vertexShader = sh.vertexShader
        .replace("#include <common>", "#include <common>\nvarying vec3 vWPos;")
        .replace("#include <worldpos_vertex>", "#include <worldpos_vertex>\nvWPos = (modelMatrix * vec4(transformed, 1.0)).xyz;");
      sh.fragmentShader = sh.fragmentShader
        .replace("#include <common>", "#include <common>\nvarying vec3 vWPos; uniform vec3 uGlowCol; uniform float uGlow;")
        .replace("#include <emissivemap_fragment>", `#include <emissivemap_fragment>
          { float d = clamp(-vWPos.y / 1.74, 0.0, 1.0);           // 0 at the rim, 1 at the bottom
            vec3 c = mix(uGlowCol * 0.22, mix(uGlowCol, vec3(1.0, 0.8, 0.6), 0.35) * 1.1, d * d);
            totalEmissiveRadiance += c * uGlow; }`);
    };
  }
  if (name === "light metal") m.color.setRGB(0.75, 0.55, 0.3); // gold band in the renders
  if (name === "grey metal") m.roughness = 0.25;
}

/*
*/
async function init() {
  const canvas = document.getElementById("gl");
  if (!canvas) return fail("no canvas");

  let renderer;
  try {
    renderer = new THREE.WebGLRenderer({ canvas, antialias: true, powerPreference: "high-performance" });
  } catch (e) { return fail(e.message); }
  if (!renderer.getContext()) return fail("no context");

  let data;
  try {
    data = await (await fetch("assets/scene/scene.json")).json();
  } catch (e) { return fail("scene data: " + e.message); }

  let pixelRatio = Math.min(window.devicePixelRatio || 1, 1.75);
  renderer.setPixelRatio(pixelRatio);
  renderer.toneMapping = THREE.AgXToneMapping;
  renderer.toneMappingExposure = 1.0;
  RectAreaLightUniformsLib.init();

  const scene = new THREE.Scene();
  scene.background = new THREE.Color(0, 0, 0);
  const root = new THREE.Group();
  root.rotation.x = -Math.PI / 2;
  scene.add(root);

  // uniform world lighting (Blender world colour x strength)
  // studio environment for reflections dark world + soft panels placed like the Blender lights
  function makeEnv(light) {
    const env = new THREE.Scene();
    const k = light ? 0.55 : 0.012;
    const sky = light ? new THREE.Color(LIGHT_PALETTE.shadow).multiplyScalar(k / 0.6) : new THREE.Color(k, k * 0.97, k * 0.95);
    env.add(new THREE.Mesh(new THREE.SphereGeometry(20, 16, 12), new THREE.MeshBasicMaterial({ color: sky, side: THREE.BackSide })));
    const panel = (w, h, c, pos) => {
      const m = new THREE.Mesh(new THREE.PlaneGeometry(w, h), new THREE.MeshBasicMaterial({ color: c, side: THREE.DoubleSide }));
      m.position.set(...pos); m.lookAt(0, 0, 0); env.add(m);
    };
    // Blender Area light at x 4.97, y minus 6.02, z 5.83 becomes three (x, z, minus y)
    panel(5, 5, new THREE.Color(light ? 3 : 2.2, light ? 2.85 : 1.3, light ? 2.7 : 0.8), [5, 6, 6]);
    panel(8, 3, new THREE.Color(light ? 1.2 : 0.25, light ? 1.2 : 0.2, light ? 1.25 : 0.18), [-8, 5, -6]);
    panel(10, 10, new THREE.Color(light ? 1.5 : 0.06, light ? 1.45 : 0.055, light ? 1.38 : 0.05), [0, 12, 0]);
    // pit glow seen from above
    panel(2, 2, new THREE.Color(light ? 2 : 1.6, light ? 1.0 : 0.6, light ? 0.85 : 1.2), [0, -6, 0]);
    return env;
  }
  // Crimson near black red room the ghost orange glow behind and above ember red side strips orange pit glow below
  function makeCrimsonEnv() {
    const env = new THREE.Scene();
    env.add(new THREE.Mesh(new THREE.SphereGeometry(20, 16, 12), new THREE.MeshBasicMaterial({ color: new THREE.Color(0.02, 0.003, 0.002), side: THREE.BackSide })));
    const panel = (w, h, c, pos) => {
      const m = new THREE.Mesh(new THREE.PlaneGeometry(w, h), new THREE.MeshBasicMaterial({ color: c, side: THREE.DoubleSide }));
      m.position.set(...pos); m.lookAt(0, 0, 0); env.add(m);
    };
    panel(7, 4, new THREE.Color(3.4, 1.0, 0.3), [0, 4, -7]);
    panel(3, 8, new THREE.Color(1.6, 0.18, 0.06), [-7, 2, -2]);
    panel(3, 8, new THREE.Color(1.6, 0.18, 0.06), [7, 2, -2]);
    panel(10, 10, new THREE.Color(0.18, 0.03, 0.02), [0, 11, 3]);
    panel(2.4, 2.4, new THREE.Color(2.4, 0.9, 0.25), [0, -6, 0]);
    panel(2.2, 2.2, new THREE.Color(5.0, 3.8, 2.8), [-3.5, 5, 4]);   // small warm white softbox crisp highlights on the black shell
    return env;
  }
  const pmrem = new THREE.PMREMGenerator(renderer);
  const envMaps = { dark: pmrem.fromScene(makeEnv(false), 0.02).texture, light: pmrem.fromScene(makeEnv(true), 0.02).texture, crimson: pmrem.fromScene(makeCrimsonEnv(), 0.02).texture };
  scene.environment = envMaps.dark;

  /* Materials */
  const materials = {};
  for (const [name, info] of Object.entries(data.materials)) {
    materials[name] = makeMaterial(info);
    tuneMaterial(name, materials[name]);
    materials[name].side = THREE.DoubleSide; // Blender renders both faces; several meshes have flipped normals
  }
  // crimson scene wet dark floor and a coral orange pit (own copies dark and light stay untouched)
  for (const n of ["body", "in", "dark metal"]) {
    if (!data.materials[n]) continue;
    materials[n + "@crimson"] = makeMaterial(data.materials[n]);
    tuneMaterial(n + "@crimson", materials[n + "@crimson"]);
    materials[n + "@crimson"].side = THREE.DoubleSide;
  }
  // scene.environmentIntensity overrides envMapIntensity so give these two their own env map to control their reflections
  if (materials["dark metal@crimson"]) { materials["dark metal@crimson"].envMap = envMaps.crimson; materials["dark metal@crimson"].envMapIntensity = 1.4; }
  if (materials["body@crimson"]) { materials["body@crimson"].envMap = envMaps.crimson; materials["body@crimson"].envMapIntensity = 0.3; }
  if (materials["in@crimson"]) materials["in@crimson"].userData.uGlow.value = 2.6;   // the pit is the brightest thing in the poster
  // light scene gets its own pit material (the .blend shares "in" between both scenes)
  if (data.materials["in"]) {
    materials["in@light"] = makeMaterial(data.materials["in"]);
    tuneMaterial("in@light", materials["in@light"]);
    materials["in@light"].side = THREE.DoubleSide;
  }
  const linesMats = { dark: makeLinesMaterial(false), light: makeLinesMaterial(true), crimson: makeLinesMaterial(false, true) };
  linesMats.crimsonBars = makeLinesMaterial(false, true);          // the pit bars glow less than the wires (poster dim gold pipes)
  linesMats.crimsonBars.userData.uGlowK.value = 2.8; linesMats.crimsonBars.userData.uTh.value = 0.6;

  /* build both sets */
  const geoCache = {};
  function getGeometry(key, smooth) {
    const k = key + (smooth ? "|s" : "|c");
    if (geoCache[k]) return geoCache[k];
    const m = data.meshes[key];
    let g = new THREE.BufferGeometry();
    g.setAttribute("position", new THREE.BufferAttribute(new Float32Array(b64ToBuffer(m.pos)), 3));
    g.setIndex(new THREE.BufferAttribute(new Uint32Array(b64ToBuffer(m.idx)), 1));
    m.groups.forEach((gr) => g.addGroup(gr.start, gr.count, gr.m));
    if (smooth) g.computeVertexNormals();
    else {
      const gs = g.groups.slice();
      g = toCreasedNormals(g, 0.6);
      // toCreasedNormals returns non indexed geometry rebuild groups on it (triangle order unchanged)
      g.clearGroups(); gs.forEach((gr) => g.addGroup(gr.start, gr.count, gr.materialIndex));
    }
    return (geoCache[k] = g);
  }

  const sets = {};
  data.sets.crimson = data.sets.dark; // same droid wires and pit own materials camera and props
  for (const [key, set] of Object.entries(data.sets)) {
    const group = new THREE.Group();
    group.visible = false;
    root.add(group);
    const objs = {};
    const lights = [];
    const lines = [];
    let camNode = null;
    for (const n of set.nodes) {
      let o;
      if (n.type === 1 && n.gn && /^Geometry Nodes/.test(n.gn)) {
        const kind = n.gn.endsWith("2") ? 2 : 1;
        const L = new Lines(kind, key === "crimson" && kind === 2 ? linesMats.crimsonBars : linesMats[key]);
        lines.push({ L, kind });
        o = L.mesh;
        o.userData.gn = true;
      } else if (n.type === 1) {
        const smooth = n.mods.some((m) => m.type === 1);
        const g = getGeometry(n.mesh, smooth);
        const mats = (n.mats || []).map((m) => (m && ((key !== "dark" && materials[m + "@" + key]) || materials[m])) || materials["dark metal"]);
        const slots = Math.max(1, ...g.groups.map((x) => x.materialIndex + 1));
        while (mats.length < slots) mats.push(mats[0] || materials["dark metal"]);
        o = new THREE.Mesh(g, mats.length > 1 ? mats : mats[0]);
      } else if (n.type === 10) {
        const li = data.lights[n.light];
        const s = n.size[0];
        if (li.type === 4) {
          o = new THREE.RectAreaLight(col(li.color), 1, li.size, li.sizey); // object scale comes from the node matrix
        } else {
          o = new THREE.PointLight(col(li.color), 1, 0, 2);
        }
        o.userData.light = { name: n.light, info: li, scale: s };
        lights.push(o);
      } else {
        o = new THREE.Object3D();
      }
      o.name = n.name;
      if (n.hide) o.visible = false;
      o.userData.node = n;
      o.matrixAutoUpdate = false;
      o.matrix.fromArray(n.matrix);
      if (key === "crimson") {                                  // poster layout wires run off both edges the pit bars stand up like organ pipes
        if (n.name === "lines down") o.matrix.multiply(new THREE.Matrix4().makeScale(2.2, 2.2, -0.45));
        // the poster has no sunken pit the droid hovers over a low stepped platform (crimson.js builds floor and platform)
      }
      o.matrixWorldNeedsUpdate = true;
      objs[n.name] = o;
      if (n.type === 11) camNode = n;
    }
    for (const n of set.nodes) (n.parent && objs[n.parent] ? objs[n.parent] : group).add(objs[n.name]);
    // bounce light from the glowing pit (Cycles gets this from GI)
    const fill = new THREE.PointLight(key === "light" ? 0xffc8b4 : key === "crimson" ? 0xff6a24 : 0xffb35c, 1, 3.5, 1.6);
    fill.position.set(0, -1.25, 0); // three coords (Y up), inside the pit under the robot
    fill.userData.fill = true;
    group.add(fill);
    sets[key] = { group, objs, lights, fill, lines, camNode, nodes: set.nodes, world: data.worlds[set.world] };
    // crimson the poster droid has short tucked legs slide each leg (upper arm and the lower leg and foot under it)
    // up into the body along the robot own up axis (+z in robot space) legUp is in robot space units the legs local axes differ
    // per leg so that axis is mapped into each leg parent frame the robot to leg transform is static (only the robot
    // node itself is animated) so this is done once
    if (key === "crimson" && CRIMSON_ROBOT.legUp) {
      group.updateMatrixWorld(true);
      const robot = Object.entries(objs).find(([nm]) => /^Simple Sci-Fi Drone Robot$/.test(nm))?.[1];
      for (const [name, o] of Object.entries(objs)) {
        if (!robot || !/^upper arm \d$/.test(name) || !o.parent) continue;
        const rel = new THREE.Matrix4().copy(o.parent.matrixWorld).invert().multiply(robot.matrixWorld);
        const d = new THREE.Vector3(0, 0, CRIMSON_ROBOT.legUp).applyMatrix3(new THREE.Matrix3().setFromMatrix4(rel));
        o.matrix.premultiply(new THREE.Matrix4().makeTranslation(d.x, d.y, d.z)); o.matrixWorldNeedsUpdate = true;
      }
    }
  }

  /* animation targets */
  // Actions are bound exactly as in the .blend (object AnimData.action) The light scene
  // copies (".001") have no animation in the file they get the interactive idle motion only
  const A = data.actions;
  const ROBOT = /^Simple Sci-Fi Drone Robot(\.\d+)?$/, HEAD = /^head control(\.\d+)?$/;
  const extra = { headYaw: 0, headPitch: 0, spin: 0, bob: 0 };
  const _m = new THREE.Matrix4(), _q = new THREE.Quaternion(), _e = new THREE.Euler();
  // crimson poster layout the droid is scaled up about its feet the wires run off both edges of the frame
  const _cs = { lines: [1.9, 1.7, 1.2] }, _co = { lines: [0, -0.2, 0.6] }, _cr = { lines: [0, -0.07, 0] };   // crimson wires wider lifted tilted so the band rises to the right like the poster scale and offset of the wires in the crimson layout
  function crimsonScale(set, name, isRobot, v) {
    if (set !== sets.crimson) return v;
    if (isRobot) return v.multiplyScalar(CRIMSON_ROBOT.scale);
    const k = _cs[name]; return k ? v.multiply(new THREE.Vector3(...k)) : v;
  }
  function applyNodeAnim(set, frame, t) {
    for (const [name, o] of Object.entries(set.objs)) {
      const n = o.userData.node;
      const isRobot = ROBOT.test(name), isHead = HEAD.test(name);
      const act = A[name + "Action"];
      if (!act && !isRobot && !isHead) continue;
      const loc = [0, 1, 2].map((i) => curveValue(act, "location", i, frame, n.loc[i]));
      const rot = [0, 1, 2].map((i) => curveValue(act, "rotation_euler", i, frame, n.rot[i]));
      if (isRobot) {
        if (!act) loc[2] += Math.sin(t * 1.4) * 0.04; // idle hover for the static light scene robot
        loc[2] += extra.bob;
        if (set === sets.crimson) loc[2] += CRIMSON_ROBOT.lift;   // crimson lowered into the pit scaled up below
        rot[2] += extra.spin;
      }
      if (isHead) { rot[2] += extra.headYaw; rot[0] += extra.headPitch; }
      if (set === sets.crimson && _co[name]) { loc[0] += _co[name][0]; loc[1] += _co[name][1]; loc[2] += _co[name][2]; rot[0] += _cr[name][0]; rot[1] += _cr[name][1]; rot[2] += _cr[name][2]; }
      const m = new THREE.Matrix4().compose(
        new THREE.Vector3(...loc),
        _q.setFromEuler(_e.set(rot[0], rot[1], rot[2], "ZYX")),
        crimsonScale(set, name, isRobot, new THREE.Vector3(...n.size))
      );
      if (n.pinv) m.premultiply(_m.fromArray(n.pinv));
      o.matrix.copy(m);
    }
  }

  /* camera */
  const camera = new THREE.OrthographicCamera(-2.65, 2.65, 1.656, -1.656, -300, 600);
  const camHolder = new THREE.Object3D();
  camHolder.matrixAutoUpdate = false;
  root.add(camHolder);
  camHolder.add(camera);
  camera.rotation.set(0, 0, 0);
  const camInfo = Object.values(data.cameras)[0];
  const mouse = { x: 0, y: 0, sx: 0, sy: 0 };
  // Pointer presence for the head tracking `look` is the raw cursor in NDC like units (x right y down)
  const look = { x: 0, y: 0, has: false, inside: false, leftAt: 0, lastMove: 0 };
  const pointerLeft = () => { look.inside = false; look.leftAt = performance.now() / 1000; mouse.x = mouse.y = 0; };
  window.addEventListener("pointermove", (e) => {
    mouse.x = look.x = (e.clientX / window.innerWidth) * 2 - 1;
    mouse.y = look.y = (e.clientY / window.innerHeight) * 2 - 1;
    look.has = look.inside = true; look.lastMove = performance.now() / 1000;   // counts over menus and buttons too
  });
  // cursor left the browser window window lost focus finger lifted stop staring at the last edge position
  document.documentElement.addEventListener("mouseleave", pointerLeft);
  window.addEventListener("blur", pointerLeft);
  window.addEventListener("pointerup", (e) => { if (e.pointerType !== "mouse") pointerLeft(); });
  document.addEventListener("visibilitychange", () => { if (document.hidden) pointerLeft(); });

  /* crimson scene stone lettering ghost haze embers (src/crimson.js) */
  const crimson = createCrimson({ scene, renderer });
  crimson.ready.catch((e) => console.warn("crimson props failed to load:", e));
  let cam = camera; // the camera of the scene on screen (orthographic Blender camera, or the crimson perspective camera)

  /* post processing */
  // Multisampled (MSAA) render target the post processing chain bypasses the canvas antialiasing which left the glowing
  // wires pit bars and ghost edges stair stepped 4 samples on desktop 2 on touch devices to save fill rate
  const msaa = renderer.capabilities.isWebGL2 ? (matchMedia("(pointer: coarse)").matches ? 2 : 4) : 0;
  const composer = new EffectComposer(renderer, new THREE.WebGLRenderTarget(1, 1, { type: THREE.HalfFloatType, samples: msaa }));
  const renderPass = new RenderPass(scene, camera);
  composer.addPass(renderPass);
  const bloom = new UnrealBloomPass(new THREE.Vector2(512, 512), 0.18, 0.5, 1.0);
  composer.addPass(bloom);
  composer.addPass(new OutputPass());
  // AgX High Contrast look approximated with an S curve in display space
  const contrast = new ShaderPass({
    uniforms: { tDiffuse: { value: null }, uK: { value: 1.18 } },
    vertexShader: "varying vec2 vUv; void main(){ vUv=uv; gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.); }",
    fragmentShader: "uniform sampler2D tDiffuse; uniform float uK; varying vec2 vUv; void main(){ vec4 c=texture2D(tDiffuse,vUv); vec3 x=clamp(c.rgb,0.,1.); vec3 y=0.5+(x-0.5)*uK; y=mix(x*x*(3.0-2.0*x),y,0.35); gl_FragColor=vec4(clamp(y,0.,1.),c.a); }",
  });
  composer.addPass(contrast);

  function resize() {
    const w = canvas.clientWidth || window.innerWidth, h = canvas.clientHeight || window.innerHeight;
    if (w < 2 || h < 2) return;                      // hidden tab collapsed iframe keep the last size instead of a NaN aspect
    renderer.setSize(w, h, false);
    composer.setSize(w, h);
    const aspect = w / h;
    // Blender orthographic camera ortho_scale = frame width (sensor fit auto)
    // reference frames (1600x1000) show ~4.42 x 2.76 units keep that height on wide
    // screens and keep at least ~3.2 units of width on tall (mobile) screens
    let halfH = VIEW_H / 2, halfW = halfH * aspect;
    if (halfW < 1.6) { halfW = 1.6; halfH = halfW / aspect; }
    camera.left = -halfW; camera.right = halfW;
    camera.top = halfH + VIEW_Y; camera.bottom = -halfH + VIEW_Y;
    camera.updateProjectionMatrix();
    crimson.resize(w, h);
  }
  // resize on window resize orientation change the mobile address bar showing hiding split screen and foldables
  let resizeRaf = 0;
  const queueResize = () => { cancelAnimationFrame(resizeRaf); resizeRaf = requestAnimationFrame(resize); };
  window.addEventListener("resize", queueResize);
  window.addEventListener("orientationchange", () => setTimeout(resize, 250));
  if (window.visualViewport) window.visualViewport.addEventListener("resize", queueResize);
  if (window.ResizeObserver) new ResizeObserver(queueResize).observe(canvas);
  resize();


  /* theme (dark = "Scene black" light = "Scene white") with a dip to black transition */
  const THEMES = ["dark", "light", "crimson"];
  let themeName = THEMES.includes(document.documentElement.dataset.scene) ? document.documentElement.dataset.scene : "dark";
  let pendingTheme = null, switchT = 1; // switchT 0..1 progress of the transition
  window.addEventListener("scene-change", (e) => {
    const next = THEMES[e.detail.index] || "dark";
    if (next === themeName && pendingTheme === null) return;
    pendingTheme = next; switchT = 0;
  });
  let introPending = themeName === "crimson"; // letters assemble out of rubble when the crimson scene appears
  let shown = null;
  function showSet(name) {
    if (shown === name) return;
    shown = name;
    for (const [k, s] of Object.entries(sets)) s.group.visible = k === name;
  }

  /* interaction head follows the pointer drag spins the robot click pokes it */
  const ray = new THREE.Raycaster(), ndc = new THREE.Vector2();
  const drag = { on: false, moved: 0, x: 0, t: 0, vel: 0, dir: 1, target: null, fling: false }; // vel = spin speed in rad/s
  // Which way is "left to right" A positive extra.spin moves the robot top/back (what you see sweeping
  // across the head) right to left and the near surface left to right (measured on screen with the clock frozen)
  // The old code always used a positive spin i.e. always right to left Now the pointer decides
  //   drag right  / click on the left half  => the head sweeps left to right  => spin < 0
  //   drag left   / click on the right half => the head sweeps right to left  => spin > 0
  // Setting SPIN_FLIP to minus 1 reverses all of it at once (use it if the near surface should follow the pointer instead)
  const SPIN_FLIP = 1;
  const SPIN_PER_PX = -0.006 * SPIN_FLIP; // rad per pixel dragged
  const TAU = Math.PI * 2;
  const poke = { v: 0, t: 0 };   // bob spring velocity, emission flash timer
  let hovering = false, lastInput = performance.now();
  const robotMeshes = (set) => {
    if (!set._robot) {
      const r = Object.entries(set.objs).find(([n]) => ROBOT.test(n))[1];
      set._robotRoot = r;
      set._robot = []; r.traverse((o) => o.isMesh && set._robot.push(o));
    }
    return set._robot;
  };
  // first robot hit under the pointer (or null), plus the pointer in NDC
  function hitRobot(cx, cy) {
    const r = canvas.getBoundingClientRect();
    ndc.set(((cx - r.left) / r.width) * 2 - 1, -((cy - r.top) / r.height) * 2 + 1);
    ray.setFromCamera(ndc, cam);
    return ray.intersectObjects(robotMeshes(sets[shown || themeName]), false)[0] || null;
  }
  // Where on the robot it was clicked. Minus 1 is far left, 0 is on the spin axis and 1 is far right. Measured on screen
  // against the robot own vertical spin axis (not its bounding box which is skewed by arms and legs) and
  // normalised by the robot body radius so it works at any window size
  const _o = new THREE.Vector3(), _a = new THREE.Vector3(), _b = new THREE.Vector3(), _h = new THREE.Vector3(), _c = new THREE.Vector3(), _bb = new THREE.Box3();
  function clickSide(hit) {
    const set = sets[shown || themeName];
    set._robotRoot.updateWorldMatrix(true, false);
    set._robotRoot.getWorldPosition(_o);
    _a.copy(_o).project(cam);
    _b.copy(_o); _b.y += 1; _b.project(cam);                       // world up (the robot spins about it)
    _h.copy(hit.point).project(cam);
    const k = (_h.y - _a.y) / (Math.abs(_b.y - _a.y) > 1e-6 ? _b.y - _a.y : 1e-6);
    const axisX = _a.x + k * (_b.x - _a.x);                           // spin axis x on screen at the click height
    if (!set._radius) {                                               // horizontal reach of the body, in world units
      const body = Object.entries(set.objs).find(([n]) => /^body(\.\d+)?$/.test(n));
      _bb.setFromObject(body ? body[1] : set._robotRoot);
      set._radius = Math.max(0.2, Math.max(_bb.max.x - _bb.min.x, _bb.max.z - _bb.min.z) / 2);
    }
    _c.setFromMatrixColumn(cam.matrixWorld, 0).normalize().multiplyScalar(set._radius).add(_o).project(cam);   // works for ortho and perspective
    const radiusNdc = Math.max(1e-3, Math.abs(_c.x - _a.x));
    return THREE.MathUtils.clamp((_h.x - axisX) / radiusNdc, -1, 1);
  }
  canvas.addEventListener("pointerdown", (e) => {
    drag.on = true; drag.moved = 0; drag.x = e.clientX; drag.t = e.timeStamp; drag.vel = 0; drag.target = null;
    canvas.setPointerCapture(e.pointerId); canvas.classList.add("is-dragging");
  });
  canvas.addEventListener("pointermove", (e) => {
    lastInput = performance.now();
    if (drag.on) {
      const dx = e.clientX - drag.x; drag.x = e.clientX; drag.moved += Math.abs(dx);
      const dA = dx * SPIN_PER_PX, dt = Math.max(0.008, (e.timeStamp - drag.t) / 1000); drag.t = e.timeStamp;
      extra.spin += dA;
      if (dx) { drag.vel = THREE.MathUtils.clamp(drag.vel * 0.5 + (dA / dt) * 0.5, -14, 14); drag.dir = Math.sign(dA); }
    } else {
      let h = !!hitRobot(e.clientX, e.clientY);
      if (!h && crimsonOn()) {                                // ghost and letters are clickable too (throttled letters are heavy to ray test)
        const t = performance.now();
        if (t - lastPropHover > 60) { lastPropHover = t; const [nx, ny] = ndcOf(e); propHover = crimson.pickGhost(nx, ny) || !!crimson.pickGlyph(nx, ny); }
        h = propHover;
      } else propHover = false;
      if (h !== hovering) { hovering = h; canvas.classList.toggle("is-hover", h); }
    }
  });
  const crimsonOn = () => (shown || themeName) === "crimson";
  const ndcOf = (e) => { const r = canvas.getBoundingClientRect(); return [((e.clientX - r.left) / r.width) * 2 - 1, -((e.clientY - r.top) / r.height) * 2 + 1]; };
  let propHover = false, lastPropHover = 0;
  // click on the ghost shatter all the lettering or call it back Click on a letter it and its neighbours burst
  function clickCrimson(e) {
    const [nx, ny] = ndcOf(e), t = performance.now() / 1000;
    if (crimson.pickGhost(nx, ny)) { toggleShatter(t); }
    else { const g = crimson.pickGlyph(nx, ny); if (g) { crimson.breakGlyph(g, t); crimson.pulse(0.5); } }
  }
  function toggleShatter(t = performance.now() / 1000) {
    crimson.setShatter(!crimson.shattered, t); crimson.pulse(1);
    window.dispatchEvent(new CustomEvent("crimson-shatter", { detail: { on: crimson.shattered } }));
  }
  window.addEventListener("crimson-shatter-request", () => toggleShatter());
  const endDrag = (e) => {
    if (!drag.on) return;
    drag.on = false; canvas.classList.remove("is-dragging");
    if (e.timeStamp - drag.t > 90) drag.vel = 0;           // pointer rested before release no fling
    drag.fling = Math.abs(drag.vel) > 1.5;                 // a real throw carries on to the next full turn a gentle release just eases back
    if (drag.moved < 6) { const hit = hitRobot(e.clientX, e.clientY); if (hit) pokeRobot(clickSide(hit)); else if (crimsonOn()) clickCrimson(e); }
  };
  canvas.addEventListener("pointerup", endDrag);
  canvas.addEventListener("pointercancel", endDrag);
  // side where the robot was clicked (minus 1 is left, 1 is right) Click on the left half the head sweeps
  // left to right Click on the right half right to left Clicks near the centre line and keyboard
  // pokes alternate direction so it never always goes the same way
  let altSide = 1;
  function pokeRobot(side = 0) {
    if (Math.abs(side) < 0.15) { altSide = -altSide; side = altSide * 0.5; }
    poke.v = 0.9; poke.t = 1;                               // hop and flash the traces
    crimson.pulse(0.8);                                     // embers burst, the ghost flinches
    // click right (side > 0) => spin > 0 => head sweeps right to left (see SPIN_FLIP)
    // Always enough speed (about 2.3 to 3.7 rad of throw) to carry on to the next full turn in that direction.
    drag.vel = SPIN_FLIP * Math.sign(side) * (7 + 4 * Math.min(1, Math.abs(side)));  // rad/s decays as e to the power of minus 3t
    drag.dir = Math.sign(drag.vel); drag.target = null; drag.fling = true;
    window.dispatchEvent(new CustomEvent("robot-poke"));
  }
  window.addEventListener("robot-poke-request", () => pokeRobot());
  canvas.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pokeRobot(); }
    else if ((e.key === "s" || e.key === "S") && crimsonOn()) { e.preventDefault(); toggleShatter(); }   // keyboard route to the shatter
  });

  /* timeline */
  let started = false, startT = 0, visible = false, lastT = performance.now() / 1000;
  const startHero = () => { if (!started) { started = true; startT = performance.now() / 1000; } };
  window.addEventListener("hero-start", startHero);
  window.addEventListener("hero-replay", () => { startT = performance.now() / 1000; lineBurst = 0; for (const s of Object.values(sets)) s.lines.forEach(({ L }) => (L.lastGrow = -1)); });
  if (window.__heroStarted) startHero();
  setTimeout(startHero, 2500);

  const LOOP_A = 120, LOOP_B = 250;
  function frameAt(sec) {
    let f = 1 + sec * FPS;
    if (f > LOOP_B) { const span = LOOP_B - LOOP_A, u = (f - LOOP_B) % (2 * span); f = LOOP_B - (u < span ? u : 2 * span - u); }
    return f;
  }
  const smooth = (cur, target, k, dt) => cur + (target - cur) * (1 - Math.exp(-k * dt));

  // Head tracking helpers dampTo is a critically damped spring (Unity style SmoothDamp) whose speed is
  // capped so any target jump is followed at no more than maxSpeed rad/s with eased start and stop
  const HEAD_MAX_YAW = 1.1, HEAD_MAX_PITCH = 0.45;
  const headState = { yaw: 0, yawV: 0, pitch: 0, pitchV: 0 }, aim = { x: 0, y: 0 };
  function dampTo(s, key, target, smoothTime, maxSpeed, dt) {
    if (dt <= 0) return;
    const vk = key + "V", omega = 2 / smoothTime, x = omega * dt, e = 1 / (1 + x + 0.48 * x * x + 0.235 * x * x * x);
    const cur = s[key], maxChange = maxSpeed * smoothTime;
    const change = THREE.MathUtils.clamp(cur - target, -maxChange, maxChange);
    const tmp = (s[vk] + omega * change) * dt;
    s[vk] = (s[vk] - omega * tmp) * e;
    let out = cur - change + (change + tmp) * e;
    if ((target - cur > 0) === (out > target)) { out = target; s[vk] = 0; }     // never overshoot
    s[key] = out;
  }
  const _hp = new THREE.Vector3(), _hv = { x: 0, y: 0 };
  function headScreen(set) {                     // where the head currently is on screen (NDC, y up)
    if (!set._headObj) set._headObj = Object.entries(set.objs).find(([n]) => HEAD.test(n))?.[1] || null;
    if (!set._headObj) { _hv.x = _hv.y = 0; return _hv; }
    _hp.setFromMatrixPosition(set._headObj.matrixWorld).project(cam);
    _hv.x = Number.isFinite(_hp.x) ? _hp.x : 0; _hv.y = Number.isFinite(_hp.y) ? _hp.y : 0;
    return _hv;
  }

  /* Glowing bands one continuous flow in a single direction no back and forth
     The .blend keys the band offset (Mapping location) with an ease from frame 1 to 250 and the page used to
     ping pong it so the bands slid one way and then reversed Now the authored ease plays up to LINE_HOLD
     (near its peak speed) then the offset keeps advancing at exactly that speed so position and speed stay
     continuous and the bands never turn around */
  const LINE_PATH = 'nodes["Mapping"].inputs[1].default_value', LINE_HOLD = LOOP_A;
  const lineCurve = (fr, i) => curveValue(A["linesAction"], LINE_PATH, i, fr, 0);
  const lineVel = [0, 1].map((i) => (lineCurve(LINE_HOLD + 1, i) - lineCurve(LINE_HOLD - 1, i)) / 2); // units per frame
  const lineLoc = (fr, i) => (fr <= LINE_HOLD ? lineCurve(fr, i) : lineCurve(LINE_HOLD, i) + lineVel[i] * (fr - LINE_HOLD));
  let lineBurst = 0; // extra frames of flow gained from clicks only ever added so a click speeds the flow up never reverses it

  // Quality governor the crimson scene has three full screen noise layers and a lot of glow If the average frame takes
  // longer than ~28 ms (after the shaders have compiled) render at a lower resolution instead of dropping frames
  // Off for ?still and ?debug so captures and tests always render at the size they ask for
  const perf = { t: 0, n: 0, warm: 0 }, GOVERN = !STILL && !/[?&]debug\b/.test(location.search);
  function frame() {
    requestAnimationFrame(frame);
    const now = performance.now() / 1000, rawDt = now - lastT, dt = Math.min(0.05, rawDt); lastT = now;
    if (GOVERN && started && !document.hidden) {
      if (perf.warm < 150) perf.warm++;
      else { perf.t += Math.min(rawDt, 0.2); if (++perf.n === 90) { const avg = perf.t / 90; perf.t = perf.n = 0; if (avg > 0.028 && pixelRatio > 0.6) { pixelRatio = Math.max(0.6, pixelRatio * 0.8); renderer.setPixelRatio(pixelRatio); resize(); } } }
    }
    const sec = started ? now - startT : 0;
    const f = reduceMotion ? 120 : frameAt(sec);

    // scene switch fade out swap at the midpoint fade in
    let dip = 1;
    if (pendingTheme !== null || switchT < 1) {
      switchT = Math.min(1, switchT + Math.min(rawDt, 0.25) / 0.9); // wall clock so slow devices still switch on time
      if (switchT >= 0.5 && pendingTheme !== null) { themeName = pendingTheme; pendingTheme = null; if (themeName === "crimson") introPending = true; }
      dip = Math.abs(switchT - 0.5) * 2; dip = dip * dip * (3 - 2 * dip);
    }
    showSet(themeName);
    const set = sets[themeName];
    const animated = themeName !== "light"; // Scene black is keyframed in the .blend crimson reuses its droid wires and pit

    // interaction state
    // head follows the cursor at a believable speed
    // Pipeline raw cursor relative to where the head is on screen dead zone low pass (ignores
    // jitter and scribbling) critically damped spring with a MAX turning speed (so a cursor that is
    // flung across the screen only makes the head turn at a calm pace never snap) Idle sway takes over
    // when the cursor is gone or still for a while
    {
      const sinceMove = now - look.lastMove;
      const idle = !look.has || sinceMove > 4 || (!look.inside && now - look.leftAt > 0.6);
      let gx, gy;                                                    // desired look offset from minus 1 to 1
      if (idle) { gx = Math.sin(now * 0.35) * 0.4; gy = 0; }
      else {
        const hp = headScreen(set);                                  // head position in NDC (y up)
        gx = (look.x - hp.x) / 0.9; gy = (look.y + hp.y) / 0.9;      // cursor relative to the head, ~0.9 of the view = full turn
        const dz = 0.04;                                             // dead zone cursor right on the head = look straight at it
        gx = Math.abs(gx) < dz ? 0 : gx - Math.sign(gx) * dz; gy = Math.abs(gy) < dz ? 0 : gy - Math.sign(gy) * dz;
        gx = THREE.MathUtils.clamp(gx, -1, 1); gy = THREE.MathUtils.clamp(gy, -1, 1);
      }
      aim.x = smooth(aim.x, gx, 7, dt); aim.y = smooth(aim.y, gy, 7, dt);   // low pass scribbling averages out
      // A robot that has been spun to face away has nothing sensible to look at fade the tracking out
      const away = Math.abs(Math.atan2(Math.sin(extra.spin), Math.cos(extra.spin)));
      const w = 1 - THREE.MathUtils.smoothstep(away, 0.5, 1.3);
      const yawT = reduceMotion ? 0 : aim.x * 0.4 * w, pitchT = reduceMotion ? 0 : aim.y * 0.16 * w;
      dampTo(headState, "yaw", yawT, 0.22, HEAD_MAX_YAW, dt);        // rad/s limits yaw 1.1 pitch 0.45
      dampTo(headState, "pitch", pitchT, 0.22, HEAD_MAX_PITCH, dt);
      extra.headYaw = headState.yaw; extra.headPitch = headState.pitch;
    }
    if (!drag.on) {               // inertia then settle on the facing in the SAME direction (never swing back)
      drag.vel *= Math.exp(-3 * dt);
      extra.spin += drag.vel * dt;
      if (Math.abs(drag.vel) < 0.15) {
        if (drag.target === null) {
          // nearest authored facing (a multiple of a full turn) if that is behind the motion by more than
          // a small nudge continue forward to the next one instead of reversing
          let t = Math.round(extra.spin / TAU) * TAU;
          if (drag.fling && (t - extra.spin) * drag.dir < -0.6) t += drag.dir * TAU;   // thrown clicked carry on forward
          drag.target = t;
        }
        extra.spin = smooth(extra.spin, drag.target, 2.2, dt);
        if (Math.abs(extra.spin - drag.target) < 0.004) { extra.spin = 0; drag.target = null; }
      }
    }
    poke.v += (-60 * extra.bob - 5 * poke.v) * dt; extra.bob += poke.v * dt; // damped spring hop
    poke.t = Math.max(0, poke.t - dt * 0.9);

    applyNodeAnim(set, animated ? f : 250, now);

    // world strength animation (0.3 to 1.4 over frames 1 to 40)
    const strength = animated ? curveValue(A["WorldAction"], 'nodes["Background"].inputs[1].default_value', 0, f, 1.4) : 1.4;
    scene.environment = envMaps[themeName];
    scene.environmentIntensity = (strength / 1.4) * (themeName === "crimson" ? TUNE.crimsonEnv : TUNE.env * (themeName === "light" ? TUNE.lightEnv : 1));
    const fade = (reduceMotion ? 1 : THREE.MathUtils.clamp(sec / 0.35, 0, 1)) * dip;
    renderer.toneMappingExposure = TUNE.exposure * fade * (themeName === "light" ? TUNE.lightExposure : themeName === "crimson" ? TUNE.crimsonExposure : 1.0);
    renderer.toneMapping = themeName === "crimson" ? THREE.ACESFilmicToneMapping : THREE.AgXToneMapping;   // AgX washes deep reds toward pink; ACES keeps them crimson
    bloom.strength = themeName === "crimson" ? TUNE.crimsonBloom : 0.18;
    bloom.radius = themeName === "crimson" ? 0.6 : 0.5;
    if (themeName === "light") scene.background.set(LIGHT_PALETTE.floor).multiplyScalar(fade);
    else if (themeName === "crimson") scene.background.setRGB(0.0, 0.0, 0.0);
    else scene.background.setRGB(0.051 * strength * 0.06, 0.051 * strength * 0.058, 0.051 * strength * 0.055).multiplyScalar(fade);

    // lights
    set.fill.intensity = TUNE.fill * (themeName === "light" ? 0.6 : themeName === "crimson" ? 1.3 : 1) * (animated ? THREE.MathUtils.clamp((f - 1) / 39, 0, 1) : 1) * (1 + poke.t * 0.4);
    for (const L of set.lights) {
      const u = L.userData.light;
      let P = u.info.energy;
      if (animated && u.name === "Point") P = curveValue(A["PointAction"], "energy", 0, f, P);
      const area = L.isRectAreaLight ? u.info.size * u.scale * u.info.sizey * u.scale : 1;
      L.intensity = L.isRectAreaLight ? (P / (Math.PI * area)) * TUNE.area : P * TUNE.point;
    }

    // lines (Geometry Nodes) End.z grows from 0 to minus 3.8 over frames 1 to 40
    const grow = reduceMotion || !animated ? 1 : THREE.MathUtils.clamp(-curveValue(A["Geometry NodesAction"], 'nodes["Quadratic Bézier"].inputs[3].default_value', 2, f, -3.8) / 3.8, 0, 1);
    const lm = linesMats[themeName].userData;
    // continuous flow dark follows the authored ease then drifts on light drifts at half pace clicks add a burst of speed
    lineBurst += dt * FPS * 7 * poke.t * poke.t;
    const lf = (reduceMotion || STILL) ? LINE_HOLD + (STILL ? 36 : 0) : (animated ? 1 + sec * FPS : LINE_HOLD + now * FPS * 0.5) + lineBurst;
    lm.uLoc.value.set(lineLoc(lf, 0), lineLoc(lf, 1), 0);
    lm.uBoost.value = poke.t * poke.t;
    if (themeName === "crimson") { const bm = linesMats.crimsonBars.userData; bm.uLoc.value.copy(lm.uLoc.value); bm.uBoost.value = lm.uBoost.value; }
    for (const { L, kind } of set.lines) L.build(kind === 1 ? Math.round(grow * 200) / 200 : 1);

    // camera
    const camObj = set.objs[set.camNode.name];
    root.updateMatrixWorld(true);
    camHolder.matrix.copy(camObj.matrix);
    camHolder.matrixWorldNeedsUpdate = true;
    camera.position.set(mouse.sx * 0.05, -mouse.sy * 0.03, 0); // light parallax

    mouse.sx += (mouse.x - mouse.sx) * 0.04;
    mouse.sy += (mouse.y - mouse.sy) * 0.04;

    // crimson world (lettering ghost haze embers) and its camera
    const crimsonShown = themeName === "crimson" && shown === "crimson";
    crimson.setActive(crimsonShown);
    cam = crimsonShown ? crimson.camera : camera;
    renderPass.camera = cam;
    if (crimsonShown) {
      if (introPending && started && crimson.glyphs.length) { introPending = false; if (!STILL && !reduceMotion) crimson.introAssemble(now + 0.25); }
      const live = look.has && now - look.lastMove < 4 && (look.inside || now - look.leftAt < 0.6);
      CRIMSON_FLOOR_TIME.value = now;
      crimson.update({ dt, now, pointer: { x: look.x, y: -look.y }, hasPointer: live, still: STILL || reduceMotion });
    }

    composer.render();
    if (!visible && started) {
      visible = true;
      canvas.classList.add("is-ready");
      window.dispatchEvent(new CustomEvent("scene-ready"));
    }
  }
  if (/[?&]debug\b/.test(location.search)) window.__neat = { THREE, scene, get camera() { return cam; }, sets, renderer, TUNE, materials, linesMats, LIGHT_PALETTE, extra, drag, poke, crimson, bloom, look };
  frame();
}

init().catch((e) => fail(e.message));
