import * as THREE from "three";

/*
   Rolling gas is a finely subdivided plane whose height follows animated 3D noise lit by four coloured point lights
   that sit just in front of it. The ridges catch the light and the valleys fall into shadow which reads as slowly
   churning smoke.

   Notes
     the noise and the lighting run on the GPU (vertex shader) instead of rewriting every vertex on the CPU each frame
       so it costs almost nothing and needs no p5.js OrbitControls or dat.GUI
     crimson palette instead of random colours transparent edges so it blends into the haze behind the letters
     fewer segments on phones tablets and on small screens frozen for prefers reduced motion
   Tuned for this scene 2.4x broader swells and ~1/3 of the earlier light strength so the gas sits under the letters
   instead of competing with them
   Units. The original coefficients (xyCoef 12 zCoef 30 lights 5 apart and 20 in front on a plane ~168 units high)
   are scaled to this plane height
*/

// Ashima Arts Stefan Gustavson 3D simplex noise (MIT) returns minus 1 to 1
const SIMPLEX = /* glsl */ `
  vec3 mod289(vec3 x){ return x - floor(x * (1.0 / 289.0)) * 289.0; }
  vec4 mod289(vec4 x){ return x - floor(x * (1.0 / 289.0)) * 289.0; }
  vec4 permute(vec4 x){ return mod289(((x * 34.0) + 1.0) * x); }
  vec4 taylorInvSqrt(vec4 r){ return 1.79284291400159 - 0.85373472095314 * r; }
  float snoise(vec3 v){
    const vec2 C = vec2(1.0/6.0, 1.0/3.0); const vec4 D = vec4(0.0, 0.5, 1.0, 2.0);
    vec3 i = floor(v + dot(v, C.yyy)); vec3 x0 = v - i + dot(i, C.xxx);
    vec3 g = step(x0.yzx, x0.xyz); vec3 l = 1.0 - g; vec3 i1 = min(g.xyz, l.zxy); vec3 i2 = max(g.xyz, l.zxy);
    vec3 x1 = x0 - i1 + C.xxx; vec3 x2 = x0 - i2 + C.yyy; vec3 x3 = x0 - D.yyy;
    i = mod289(i);
    vec4 p = permute(permute(permute(i.z + vec4(0.0, i1.z, i2.z, 1.0)) + i.y + vec4(0.0, i1.y, i2.y, 1.0)) + i.x + vec4(0.0, i1.x, i2.x, 1.0));
    float n_ = 0.142857142857; vec3 ns = n_ * D.wyz - D.xzx;
    vec4 j = p - 49.0 * floor(p * ns.z * ns.z); vec4 x_ = floor(j * ns.z); vec4 y_ = floor(j - 7.0 * x_);
    vec4 x = x_ * ns.x + ns.yyyy; vec4 y = y_ * ns.x + ns.yyyy; vec4 h = 1.0 - abs(x) - abs(y);
    vec4 b0 = vec4(x.xy, y.xy); vec4 b1 = vec4(x.zw, y.zw);
    vec4 s0 = floor(b0) * 2.0 + 1.0; vec4 s1 = floor(b1) * 2.0 + 1.0; vec4 sh = -step(h, vec4(0.0));
    vec4 a0 = b0.xzyw + s0.xzyw * sh.xxyy; vec4 a1 = b1.xzyw + s1.xzyw * sh.zzww;
    vec3 p0 = vec3(a0.xy, h.x); vec3 p1 = vec3(a0.zw, h.y); vec3 p2 = vec3(a1.xy, h.z); vec3 p3 = vec3(a1.zw, h.w);
    vec4 norm = taylorInvSqrt(vec4(dot(p0,p0), dot(p1,p1), dot(p2,p2), dot(p3,p3)));
    p0 *= norm.x; p1 *= norm.y; p2 *= norm.z; p3 *= norm.w;
    vec4 m = max(0.6 - vec4(dot(x0,x0), dot(x1,x1), dot(x2,x2), dot(x3,x3)), 0.0); m = m * m;
    return 42.0 * dot(m*m, vec4(dot(p0,x0), dot(p1,x1), dot(p2,x2), dot(p3,x3)));
  }`;

const VS = /* glsl */ `
  uniform float uT, uXY, uZ, uSeed;
  varying vec3 vPos; varying vec3 vN; varying vec2 vUv;
  ${SIMPLEX}
  // 0..1 like p5 noise so the surface only rises toward the lights
  float hgt(vec2 p){ vec2 q = p / uXY; return (snoise(vec3(q + uT, uT + uSeed)) * 0.5 + 0.5) * uZ; }
  void main(){
    vec3 p = position; float e = uXY * 0.08;
    float h = hgt(p.xy), hx = hgt(p.xy + vec2(e, 0.0)), hy = hgt(p.xy + vec2(0.0, e));
    p.z += h;
    vN = normalize(vec3(h - hx, h - hy, e));
    vPos = p; vUv = uv;
    gl_Position = projectionMatrix * modelViewMatrix * vec4(p, 1.0);
  }`;

const FS = /* glsl */ `
  uniform vec3 uLP[4]; uniform vec3 uLC[4]; uniform float uLK, uLD, uOpacity, uPulse;
  varying vec3 vPos; varying vec3 vN; varying vec2 vUv;
  void main(){
    vec3 n = normalize(vN), c = vec3(0.0);
    for (int i = 0; i < 4; i++) {            // Lambert point lights, as MeshLambertMaterial + PointLight in the original
      vec3 L = uLP[i] - vPos; float d = length(L);
      float att = pow(clamp(1.0 - d / uLD, 0.0, 1.0), 2.0);
      c += uLC[i] * max(dot(n, L / d), 0.0) * att;
    }
    c *= uLK * (1.0 + uPulse);
    // soft edges so the gas melts into the haze fade the sides and the top keep it heavier low down
    float edge = smoothstep(0.0, 0.18, vUv.x) * (1.0 - smoothstep(0.82, 1.0, vUv.x)) * smoothstep(0.0, 0.12, vUv.y);
    float top = 1.0 - smoothstep(0.4, 0.92, vUv.y);
    float a = clamp(max(c.r, max(c.g, c.b)) * 2.2, 0.0, 1.0) * edge * top * uOpacity;
    if (a < 0.003) discard;
    gl_FragColor = vec4(c, a);
  }`;

/**
 * @param {object} o
 * @param {number} o.width plane width (layer units)
 * @param {number} o.height plane height (layer units)
 */
export function createGas({ width, height }) {
  const coarse = typeof matchMedia !== "undefined" && matchMedia("(pointer: coarse)").matches;
  const small = typeof innerWidth !== "undefined" && Math.min(innerWidth, innerHeight) < 600;
  // original one segment per 2 units on a ~300x168 plane (~150x84) phones get about half
  const segX = coarse || small ? 90 : 160, segY = Math.round(segX * (height / width));
  const k = height / 168;                                       // original scene units ours
  const r = 5 * k, lz = 20 * k;
  const uniforms = {
    uT: { value: 0 }, uXY: { value: 12 * k * 2.4 }, uZ: { value: 30 * k * 1.1 }, uSeed: { value: 0 },
    uLP: { value: [new THREE.Vector3(0, r, lz), new THREE.Vector3(0, -r, lz), new THREE.Vector3(r, 0, lz), new THREE.Vector3(-r, 0, lz)] },
    // crimson palette instead of chroma.random ember orange blood red hot amber deep maroon
    uLC: { value: [new THREE.Color(1.0, 0.23, 0.05), new THREE.Color(0.75, 0.04, 0.02), new THREE.Color(1.0, 0.42, 0.12), new THREE.Color(0.45, 0.02, 0.02)] },
    uLK: { value: 0.3 }, uLD: { value: 300 * k }, uOpacity: { value: 0.5 }, uPulse: { value: 0 },
  };
  const mesh = new THREE.Mesh(new THREE.PlaneGeometry(width, height, segX, segY),
    new THREE.ShaderMaterial({ uniforms, vertexShader: VS, fragmentShader: FS, transparent: true, depthWrite: false, toneMapped: false }));
  mesh.frustumCulled = false;
  const reduce = typeof matchMedia !== "undefined" && matchMedia("(prefers-reduced-motion: reduce)").matches;
  let seed = 0;
  return {
    mesh, uniforms,
    /** pointer NDC (minus 1 to 1) the original adds mouse.x + mouse.y to the noise time axis here eased so it never jumps */
    update({ now, dt, pointer, hasPointer, pulse = 0, still = false }) {
      const t = still || reduce ? 12.0 : now * 0.2;              // original Date.now() * 0.0002 (ms)
      const target = hasPointer && !still ? (pointer.x + pointer.y) * 0.35 : 0;
      seed += (target - seed) * (1 - Math.exp(-Math.min(dt, 0.1) * 1.5));
      uniforms.uT.value = t; uniforms.uSeed.value = seed; uniforms.uPulse.value = pulse;
    },
  };
}
