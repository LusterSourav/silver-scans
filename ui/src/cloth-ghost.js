import * as THREE from "three";
import { GLTFLoader } from "three/examples/jsm/loaders/GLTFLoader.js";
import { DRACOLoader } from "three/examples/jsm/loaders/DRACOLoader.js";
import { mergeGeometries } from "three/examples/jsm/utils/BufferGeometryUtils.js";

/*
   The torn cloth ghost. It covers model cloth shading, eyes and eye halos and uses WebGL
   only (licence notice licenses). There is no cloth solver. The cloth is
   the authored drape plus a slow noise crawl.

   Model space. The dome top is at y 0.34, the dome radius is ~0.315 and the face points toward +z
*/

const DOME_R = 0.315, DOME_CY = 0.025;

const GHOST_NOISE = /* glsl */ `
  float gHash(vec3 p) { p = fract(p * 0.3183099 + 0.1); p *= 17.0; return fract(p.x * p.y * p.z * (p.x + p.y + p.z)); }
  float gNoise(vec3 x) {
    vec3 i = floor(x), f = fract(x); f = f * f * (3.0 - 2.0 * f);
    return mix(mix(mix(gHash(i), gHash(i + vec3(1,0,0)), f.x), mix(gHash(i + vec3(0,1,0)), gHash(i + vec3(1,1,0)), f.x), f.y),
               mix(mix(gHash(i + vec3(0,0,1)), gHash(i + vec3(1,0,1)), f.x), mix(gHash(i + vec3(0,1,1)), gHash(i + vec3(1,1,1)), f.x), f.y), f.z);
  }`;

/* Sheet coverage */
const clamp01 = (v) => Math.max(0, Math.min(1, v));
const sstep = (a, b, v) => { const t = clamp01((v - a) / (b - a)); return t * t * (3 - 2 * t); };
const bodyHem = (x, z) => 0.76 + 0.13 * clamp01(0.5 + 0.55 * Math.sin(x * 17 + 1.3) * 0.5 + 0.3 * Math.sin(x * 41 + z * 13 + 0.7) * 0.5 + 0.15 * Math.sin(x * 97 + 2.1) * 0.5);
const stripsTop = (x, z) => 0.60 + 0.14 * clamp01(0.5 + 0.6 * Math.sin(x * 29 + z * 7 + 0.9) * 0.5 + 0.3 * Math.sin(x * 67 + 2.2) * 0.5 + 0.15 * Math.sin(x * 151 + 0.4) * 0.5);
function sheetCoverage(name, y, z, coverage, x) {
  if (y >= -0.60) return coverage;
  if (name === "Ghost_Strips") { const top = stripsTop(x, z); return (y <= -0.72 ? coverage : 1) * sstep(top, top + 0.025, -y); }
  if (name !== "Ghost_Body" && name !== "Ghost_Head") return coverage;
  const front = clamp01((z - 0.10) / 0.10);
  const removed = sstep(0.60, 0.72, -y) * front;
  const faceCoverage = removed > 0.999 ? 1 : clamp01(coverage / (1 - removed));
  const hem = bodyHem(x, z);
  return faceCoverage * (1 - sstep(hem, hem + 0.035, -y) * front);
}

/* sculptCloth shapes the rest pose pleats and tears in the lower sheet */
function sculptCloth(geometry) {
  const p = geometry.attributes.position;
  const smooth = THREE.MathUtils.smoothstep;
  for (let i = 0; i < p.count; i++) {
    const x = p.getX(i), y = p.getY(i), z = p.getZ(i);
    const skirt = smooth(-y, 0.24, 0.9), front = smooth(z, 0.02, 0.23);
    const socket = Math.exp(-Math.pow((Math.abs(x) - 0.145) / 0.105, 4) - Math.pow((y + 0.04) / 0.13, 4));
    const faceLock = 1 - socket * front;
    const angle = Math.atan2(x, z / 0.85);
    const pleat = Math.sin(angle * 11 + y * 12 + Math.sin(angle * 4 - y * 6)) + 0.35 * Math.sin(angle * 23 - y * 19);
    const bodyFold = pleat * (0.004 + skirt * 0.008) * (1 - smooth(y, 0.17, 0.34));
    const forehead = Math.exp(-Math.pow((y - 0.16) / 0.13, 2)) * front;
    const tension = Math.sin(x * 48 + y * 10) * 0.007 + Math.sin(x * 23 - y * 15) * 0.006 + Math.sin(x * 105 + y * 35) * 0.0025;
    const amount = (bodyFold + forehead * tension) * faceLock;
    const radius = Math.max(0.05, Math.hypot(x, z));
    const tail = smooth(-y, 0.58, 1.05);
    p.setXYZ(i, x + x / radius * amount * (1 - tail), y,
      z + z / radius * amount * (1 - tail) + tail * (Math.sin(x * 27 + y * 9.5) * 0.022 + Math.sin(x * 51 - y * 13) * 0.008));
  }
  const kept = [], index = geometry.index;
  const tears = [[-0.27, -0.42, 0.026, 0.13], [0.26, -0.48, 0.035, 0.16], [-0.13, -0.66, 0.033, 0.09]];
  for (let i = 0; i < index.count; i += 3) {
    const ids = [index.getX(i), index.getX(i + 1), index.getX(i + 2)];
    const x = ids.reduce((n, id) => n + p.getX(id), 0) / 3, y = ids.reduce((n, id) => n + p.getY(id), 0) / 3, z = ids.reduce((n, id) => n + p.getZ(id), 0) / 3;
    const cut = z > 0.10 && tears.some(([cx, cy, rx, ry]) => {
      const dx = (x - cx + Math.sin(y * 57) * 0.006 + Math.sin(y * 117) * 0.003) / rx;
      return dx * dx + (y - cy) * (y - cy) / (ry * ry) < 1;
    });
    if (!cut) kept.push(...ids);
  }
  geometry.setIndex(kept);
  p.needsUpdate = true;
}


/** Per vertex sideways offset of the authored drape. It is the mean x of the cloth at each height, relative to the shoulders. */
function bakedLean(geo) {
  const p = geo.attributes.position, c = geo.attributes.color, N = 48, y0 = -1.75, y1 = 0.35;
  const sum = new Float32Array(N), cnt = new Float32Array(N);
  const bin = (y) => Math.max(0, Math.min(N - 1, Math.floor(((y - y0) / (y1 - y0)) * N)));
  for (let i = 0; i < p.count; i++) { if (c.getW(i) < 0.1) continue; const b = bin(p.getY(i)); sum[b] += p.getX(i); cnt[b]++; }
  const mean = new Float32Array(N); let last = 0;
  for (let b = N - 1; b >= 0; b--) { if (cnt[b] > 0) last = sum[b] / cnt[b]; mean[b] = last; }   // empty bins borrow the bin above
  const sm = mean.map((_, b) => { let s = 0, n = 0; for (let k = -2; k <= 2; k++) { const j = b + k; if (j >= 0 && j < N) { s += mean[j]; n++; } } return s / n; });
  const ref = sm[bin(-0.3)], out = new Float32Array(p.count);
  for (let i = 0; i < p.count; i++) {
    const y = p.getY(i), w = 1 - THREE.MathUtils.smoothstep(y, -0.8, -0.35);   // 0 above the face, 1 down the strips
    out[i] = (sm[bin(y)] - ref) * w;
  }
  return out;
}

/* Cloth material */
function sheetMaterial(u) {
  const material = new THREE.MeshStandardMaterial({
    // Black diffuse the cloth is lit only by its own emission The Crimson scene red point lights flattened it
    // into a bright red blob Soft alpha instead of alpha to coverage the composer has no MSAA so coverage
    // turned the torn edges into hard pixel steps
    color: 0x000000, roughness: 1, metalness: 0, emissive: 0xffffff, emissiveIntensity: 1,
    transparent: true, side: THREE.DoubleSide, forceSinglePass: true, depthWrite: true,
  });
  material.onBeforeCompile = (shader) => {
    Object.assign(shader.uniforms, u);
    shader.vertexShader = shader.vertexShader
      .replace("#include <common>", `#include <common>
        attribute vec4 color;
        attribute float aLean;
        uniform float uTime, uUnstable, uSwing;
        uniform vec2 uDrag;
        varying vec4 vSheet; varying vec3 vLocal;
        ${GHOST_NOISE}`)
      .replace("#include <begin_vertex>", `#include <begin_vertex>
        vSheet = color; vLocal = position;
        transformed += objectNormal * (gNoise(position * 3.0 + vec3(0.0, uTime * 0.3, 0.0)) - 0.5) * 0.02 * uUnstable * color.g;
        // Cloth motion in place of a cloth solver
        // The model strips are authored trailing to the right (aLean = that baked sideways offset)
        // uSwing re aims them +1 = as authored (trailing right) 0 = straight down -1 = mirrored (trailing left)
        float hang = 1.0 - smoothstep(-1.4, -0.2, position.y);
        transformed.x += aLean * (uSwing - 1.0);
        // drag the lower cloth lags behind the motion and lifts a little with speed (uDrag = velocity model units per second)
        float h15 = hang * sqrt(hang);
        transformed.x -= uDrag.x * 0.10 * h15;
        transformed.y += (abs(uDrag.x) * 0.035 - uDrag.y * 0.06) * h15;
        transformed.z -= length(uDrag) * 0.04 * h15;
        // idle flutter stronger at the hem
        transformed.x += sin(uTime * 1.1 + position.y * 3.0 + position.z * 4.0) * 0.03 * hang * hang;
        transformed.z += cos(uTime * 0.8 + position.y * 2.4 + position.x * 5.0) * 0.022 * hang * hang;`);
    shader.fragmentShader = shader.fragmentShader
      .replace("#include <common>", `#include <common>
        uniform float uTime, uRed, uFlash;
        varying vec4 vSheet; varying vec3 vLocal;
        ${GHOST_NOISE}`)
      .replace("#include <normal_fragment_maps>", `#include <normal_fragment_maps>
        float fineDetail = 1.0 - smoothstep(0.35, 1.4, length(fwidth(vLocal * 95.0)));
        float fibre = gNoise(vLocal * vec3(4.0, 3.0, 4.0)) * 0.025 + gNoise(vLocal * vec3(18.0, 7.0, 18.0)) * 0.016
          + gNoise(vLocal * vec3(42.0, 21.0, 42.0)) * 0.004 * fineDetail;
        vec3 tangentX = dFdx(vViewPosition), tangentY = dFdy(vViewPosition);
        vec3 gradX = cross(tangentY, normal), gradY = cross(normal, tangentX);
        float det = dot(tangentX, gradX);
        normal = normalize(abs(det) * normal - sign(det) * (dFdx(fibre) * gradX + dFdy(fibre) * gradY));`)
      .replace("#include <alphatest_fragment>", `diffuseColor.a *= smoothstep(0.05, 0.45, vSheet.a);
        if (diffuseColor.a < 0.02) discard;`)
      .replace("#include <emissivemap_fragment>", `#include <emissivemap_fragment>
        vec3 N = normalize(normal); vec3 V = normalize(vViewPosition);
        float facing = abs(dot(N, V));
        float h = vSheet.b; float edge = clamp(vSheet.r, 0.0, 1.0);
        vec3 keyDirection = normalize((viewMatrix * vec4(-0.5, 0.55, 0.67, 0.0)).xyz);
        float key = pow(smoothstep(0.25, 1.0, dot(N, keyDirection)), 2.2);
        float inside = gl_FrontFacing ? 0.0 : 1.0;
        key *= 1.0 - 0.92 * inside;
        float wrinkle = gNoise(vLocal * vec3(4.0, 3.0, 4.0));
        float foldDark = 1.0 - 0.55 * smoothstep(0.35, 0.65, wrinkle);
        float weave = mix(0.85, mix(0.65, 1.05, gNoise(vLocal * vec3(90.0, 6.0, 90.0))), fineDetail);
        weave *= mix(0.55, 1.0, smoothstep(0.25, 0.7, gNoise(vLocal * vec3(28.0, 9.0, 28.0))));
        float charN = mix(0.55, 1.0, gNoise(vLocal * 38.0));
        float scorch = 1.0 - pow(edge, 1.6) * charN * 0.65;
        vec3 smoothHead = normalize(vec3(vLocal.x, max(vLocal.y, 0.0), vLocal.z / (0.85 * 0.85)));
        float silhouette = pow(1.0 - abs(smoothHead.z), 3.5);
        float rim = min(pow(1.0 - facing, 3.4), silhouette + 0.004);
        rim *= (1.0 - smoothstep(0.28, 0.52, h)) * (1.0 - inside);
        vec3 clothColor = mix(vec3(0.088, 0.003, 0.0003), vec3(0.08, 0.0025, 0.0003), smoothstep(0.18, 0.85, h));
        vec3 rimColor = mix(vec3(1.0, 0.53, 0.19), vec3(1.0, 0.085, 0.009), smoothstep(0.03, 0.42, h));
        vec3 glow = clothColor * (0.08 + key * 3.2) * foldDark * weave * scorch;
        glow += rimColor * rim * 9.0 * foldDark;
        vec3 transmissionDirection = normalize((viewMatrix * vec4(0.45, 0.3, -0.85, 0.0)).xyz);
        float transmission = 0.24 + 0.76 * pow(abs(dot(N, transmissionDirection)), 0.7);
        float thickness = mix(0.45, 1.0, gNoise(vLocal * vec3(9.0, 6.0, 9.0)));
        float skirt = smoothstep(0.28, 0.65, h);
        glow += vec3(0.8, 0.105, 0.008) * transmission * thickness * skirt * (1.0 - edge * 0.45) * 0.16 * (1.0 - 0.45 * inside);
        float emberPatch = smoothstep(0.62, 0.78, gNoise(vLocal * vec3(14.0, 10.0, 14.0)));
        glow += vec3(1.0, 0.065, 0.003) * emberPatch * edge * edge * (0.2 + key) * smoothstep(0.35, 0.75, h) * 0.3;
        totalEmissiveRadiance = glow * emissive.r * (1.0 + uFlash * 1.2);
        totalEmissiveRadiance *= mix(vec3(1.0), vec3(1.0, 0.18, 0.12), uRed);`);
  };
  material.customProgramCacheKey = () => "ghost-sheet";
  return material;
}

function eyeMaterial(u, center, radius) {
  return new THREE.ShaderMaterial({
    uniforms: { uCenter: { value: center }, uRadius: { value: radius }, uRed: u.uRed, uEyeIntensity: u.uEyeIntensity },
    transparent: true, depthWrite: false, side: THREE.DoubleSide,
    vertexShader: "varying vec3 vLocal; void main(){ vLocal = position; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0); }",
    fragmentShader: /* glsl */ `
      uniform vec3 uCenter; uniform float uRadius, uRed, uEyeIntensity; varying vec3 vLocal;
      void main() {
        float d = clamp(length((vLocal - uCenter).xy) / uRadius, 0.0, 1.0);
        vec3 core = vec3(1.0, 0.28, 0.012) * 3.2;
        vec3 edge = mix(vec3(1.0, 0.09, 0.004), vec3(1.0, 0.035, 0.002), uRed) * 1.6;
        gl_FragColor = vec4(mix(core, edge, smoothstep(0.15, 1.0, d)) * uEyeIntensity, 1.0);
        #include <tonemapping_fragment>
        #include <colorspace_fragment>
      }`,
  });
}

function eyeHalo(u, center, radius) {
  const halo = new THREE.Mesh(new THREE.PlaneGeometry(radius * 7, radius * 7), new THREE.ShaderMaterial({
    uniforms: { uRed: u.uRed, uEyeIntensity: u.uEyeIntensity },
    transparent: true, depthWrite: false, blending: THREE.AdditiveBlending,
    vertexShader: "varying vec2 vUv; void main(){ vUv = uv; gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0); }",
    fragmentShader: /* glsl */ `
      uniform float uRed, uEyeIntensity; varying vec2 vUv;
      void main() {
        float d = length(vUv - 0.5) * 2.0;
        float a = exp(-d * d * 12.0) * 0.1 + exp(-d * d * 4.0) * 0.025;
        gl_FragColor = vec4(mix(vec3(1.0, 0.12, 0.008), vec3(1.0, 0.03, 0.002), uRed) * a * uEyeIntensity, 1.0);
      }`,
  }));
  halo.position.copy(center).add(new THREE.Vector3(0, 0, 0.012));
  halo.renderOrder = 5;
  return halo;
}

/**
 * Loads the cloth ghost. The returned root is sized so its dome has radius 1 with the dome centre at the origin,
 * matching the procedural ghost it replaces.
 */
export async function loadClothGhost({ url, dracoPath }) {
  const draco = new DRACOLoader().setDecoderPath(dracoPath);
  const gltf = await new GLTFLoader().setDRACOLoader(draco).loadAsync(url);
  draco.dispose();
  const model = gltf.scene;
  const u = { uTime: { value: 0 }, uUnstable: { value: 1 }, uSwing: { value: 0 }, uDrag: { value: new THREE.Vector2() }, uRed: { value: 0 }, uFlash: { value: 0 }, uEyeIntensity: { value: 1 } };

  const drop = ["Ghost_Fray", "Ghost_Splatter"].map((n) => model.getObjectByName(n)).filter(Boolean);
  drop.forEach((o) => { o.removeFromParent(); o.geometry.dispose(); });

  const sheets = [], eyes = [];
  model.traverse((o) => { if (o.isMesh) (o.name.startsWith("Ghost_Eye") ? eyes : sheets).push(o); });
  for (const mesh of sheets) {
    const p = mesh.geometry.attributes.position, c = mesh.geometry.attributes.color;
    for (let i = 0; i < p.count; i++) c.setW(i, sheetCoverage(mesh.name, p.getY(i), p.getZ(i), c.getW(i), p.getX(i)));
    sculptCloth(mesh.geometry);
  }
  // keep only the attributes the shaders use so the layers merge into one draw
  const keep = ["position", "normal", "color"];
  const geos = sheets.map((m) => { const g = m.geometry; Object.keys(g.attributes).forEach((k) => keep.includes(k) || g.deleteAttribute(k)); return g; });
  const clothGeo = mergeGeometries(geos);
  clothGeo.setAttribute("aLean", new THREE.BufferAttribute(bakedLean(clothGeo), 1));
  const cloth = new THREE.Mesh(clothGeo, sheetMaterial(u));
  cloth.renderOrder = 2; cloth.frustumCulled = false;
  sheets.forEach((m) => { m.removeFromParent(); m.geometry.dispose(); });

  const root = new THREE.Group();
  root.add(cloth);
  for (const e of eyes) {
    e.geometry.computeBoundingBox();
    const box = e.geometry.boundingBox, center = box.getCenter(new THREE.Vector3());
    const radius = Math.max(box.max.x - box.min.x, box.max.y - box.min.y) * 0.55;
    e.material = eyeMaterial(u, center, radius); e.renderOrder = 4; e.frustumCulled = false;
    root.add(e, eyeHalo(u, center.clone().applyMatrix4(e.matrix), radius));
  }
  // the black void behind the torn face only behind the sockets
  const voidMesh = new THREE.Mesh(new THREE.SphereGeometry(1, 32, 24), new THREE.MeshBasicMaterial({ color: 0x000000 }));
  voidMesh.scale.set(0.3, 0.32, 0.11); voidMesh.position.set(0, -0.12, 0);
  root.add(voidMesh);

  root.scale.setScalar(1 / DOME_R);
  root.position.y = -DOME_CY / DOME_R;
  // swing an under damped spring so the strips overshoot a little and settle like cloth
  const sw = { x: 0, v: 0 }, drag = new THREE.Vector2();
  /** vx vy ghost velocity in dome radii per second (layer units ghost scale) */
  const update = (now, flash = 0, red = 0, vx = 0, vy = 0, dt = 1 / 60) => {
    dt = Math.min(dt, 0.05);
    const target = THREE.MathUtils.clamp(-vx / 2.2, -1, 1);   // moving right trail left and vice versa at rest straight down
    sw.v += ((target - sw.x) * 26 - sw.v * 6.5) * dt; sw.x += sw.v * dt;
    sw.x = THREE.MathUtils.clamp(sw.x, -1.25, 1.25);
    drag.lerp(new THREE.Vector2(vx * DOME_R, vy * DOME_R), 1 - Math.exp(-dt * 6));
    u.uSwing.value = sw.x; u.uDrag.value.copy(drag);
    u.uTime.value = now; u.uFlash.value = flash; u.uRed.value = red;
    u.uEyeIntensity.value = (0.92 + 0.08 * Math.sin(now * 2.3)) * (1 + flash * 0.6);
  };
  return { root, update };
}
