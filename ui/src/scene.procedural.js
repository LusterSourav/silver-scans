import * as THREE from "three";
import { RoomEnvironment } from "three/examples/jsm/environments/RoomEnvironment.js";
import { EffectComposer } from "three/examples/jsm/postprocessing/EffectComposer.js";
import { RenderPass } from "three/examples/jsm/postprocessing/RenderPass.js";
import { UnrealBloomPass } from "three/examples/jsm/postprocessing/UnrealBloomPass.js";
import { OutputPass } from "three/examples/jsm/postprocessing/OutputPass.js";

/*
   NeatBox hero scene
   World units the pit radius is R = 2. Floor is y = 0 camera looks down ~38deg
*/

const R = 2.0;
const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;

const THEMES = {
  dark: {
    bg: "#121110", floor: "#0d0c0c", ribbon: "#0b0a0a", glow: 0.8, bloom: 0.32,
    env: 0.22, hemi: 0.12, exposure: 0.85, floorRough: 0.34, spill: 0.4,
  },
  light: {
    bg: "#e6e3df", floor: "#d6d1cb", ribbon: "#f3f0ec", glow: 0.35, bloom: 0.25,
    env: 1.1, hemi: 2.2, exposure: 1.15, floorRough: 0.5, spill: 0.35,
  },
};

function fail(reason) {
  console.warn("[scene] WebGL scene unavailable:", reason);
  window.dispatchEvent(new CustomEvent("scene-fail"));
}

function init() {
  const canvas = document.getElementById("gl");
  if (!canvas) return fail("no canvas");

  let renderer;
  try {
    renderer = new THREE.WebGLRenderer({ canvas, antialias: true, powerPreference: "high-performance" });
  } catch (e) {
    return fail(e.message);
  }
  if (!renderer.getContext()) return fail("no context");

  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.75));
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.0;

  const scene = new THREE.Scene();
  scene.background = new THREE.Color("#000000");

  const pmrem = new THREE.PMREMGenerator(renderer);
  scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
  scene.environmentIntensity = 0.45;

  /* Camera */
  const camera = new THREE.PerspectiveCamera(28, 1.6, 0.1, 200);
  const target = new THREE.Vector3(0, 0.7, 0);
  const camDir = new THREE.Vector3(0, Math.sin(THREE.MathUtils.degToRad(38)), Math.cos(THREE.MathUtils.degToRad(38)));
  const camDist = 13.4;
  const mouse = { x: 0, y: 0, sx: 0, sy: 0 };

  /* Shared uniforms */
  const U = {
    uTime: { value: 0 },
    uReach: { value: 0 },
    uGlow: { value: 1 },
    uSpill: { value: 1 },
  };

  /* Floor with circular hole */
  const shape = new THREE.Shape();
  shape.moveTo(-70, -70); shape.lineTo(70, -70); shape.lineTo(70, 70); shape.lineTo(-70, 70); shape.closePath();
  const hole = new THREE.Path();
  hole.absarc(0, 0, R, 0, Math.PI * 2, true);
  shape.holes.push(hole);
  const floorGeo = new THREE.ShapeGeometry(shape, 96);
  floorGeo.rotateX(-Math.PI / 2);
  const floorMat = new THREE.MeshStandardMaterial({ color: "#0d0c0c", roughness: 0.38, metalness: 0.5 });
  const floor = new THREE.Mesh(floorGeo, floorMat);
  scene.add(floor);

  // dark lip around the hole
  const lip = new THREE.Mesh(
    new THREE.TorusGeometry(R + 0.02, 0.035, 12, 128),
    new THREE.MeshStandardMaterial({ color: "#1a1412", roughness: 0.3, metalness: 0.9 })
  );
  lip.rotation.x = Math.PI / 2;
  scene.add(lip);

  // warm light spill on the floor around the hole
  const spillMat = new THREE.ShaderMaterial({
    transparent: true, depthWrite: false, blending: THREE.AdditiveBlending,
    uniforms: U,
    vertexShader: `varying vec3 vW; void main(){ vec4 w = modelMatrix*vec4(position,1.); vW=w.xyz; gl_Position=projectionMatrix*viewMatrix*w; }`,
    fragmentShader: `varying vec3 vW; uniform float uSpill;
      void main(){ float d=length(vW.xz); if(d<${R.toFixed(2)}) discard;
        float k = exp(-(d-${R.toFixed(2)})*0.55);
        vec3 c = mix(vec3(0.95,0.35,0.30), vec3(1.0,0.62,0.35), smoothstep(0.,1.,k));
        gl_FragColor = vec4(c*k*0.05*uSpill, 1.); }`,
  });
  const spill = new THREE.Mesh(new THREE.PlaneGeometry(40, 40).rotateX(-Math.PI / 2), spillMat);
  spill.position.y = 0.002;
  scene.add(spill);

  /* Pit wall (pink gradient + glowing vertical traces) */
  const wallGeo = new THREE.CylinderGeometry(R, R * 0.97, 8, 160, 1, true);
  wallGeo.translate(0, -4, 0);
  const wallMat = new THREE.ShaderMaterial({
    side: THREE.BackSide,
    uniforms: U,
    vertexShader: `varying vec3 vP; void main(){ vP = position; gl_Position = projectionMatrix*modelViewMatrix*vec4(position,1.); }`,
    fragmentShader: `
      varying vec3 vP; uniform float uTime; uniform float uGlow;
      float h(float n){ return fract(sin(n*127.1)*43758.5453); }
      void main(){
        float depth = -vP.y;
        float ang = atan(vP.z, vP.x);
        // base gradient magenta rim hot pink white/peach glow at depth
        vec3 magenta = vec3(0.62,0.10,0.38);
        vec3 pink    = vec3(1.00,0.45,0.60);
        vec3 peach   = vec3(1.00,0.80,0.66);
        vec3 white   = vec3(1.00,0.97,0.93);
        vec3 col = mix(magenta, pink, smoothstep(0.0,1.6,depth));
        col = mix(col, peach, smoothstep(1.7,2.9,depth));
        col = mix(col, white, smoothstep(2.6,3.5,depth));
        col *= 0.78 + 0.22*smoothstep(0.0,0.5,depth);
        // vertical traces running down the wall
        float N = 150.0;
        float k = (ang/6.2831853 + 0.5) * N;
        float id = floor(k);
        float f = fract(k);
        float on = step(0.32, h(id));
        float len = 0.5 + 2.8*h(id+11.7);
        float line = smoothstep(0.38,0.46,f)*(1.0-smoothstep(0.58,0.66,f));
        float run = 1.0 - smoothstep(len-0.35, len, depth);
        float flick = 0.75 + 0.25*sin(uTime*1.6 + id*1.7);
        float tr = on*line*run*flick;
        vec3 trace = vec3(1.0,0.82,0.66)*1.2;
        col = mix(col*0.82, trace, tr*0.85*uGlow) + trace*tr*0.2*uGlow;
        // darker rim shadow just under the lip
        col *= mix(0.55, 1.0, smoothstep(0.0,0.35,depth));
        gl_FragColor = vec4(col,1.0);
      }`,
  });
  scene.add(new THREE.Mesh(wallGeo, wallMat));

  /* Circuit traces on the floor */
  const basePath = [
    [-26, 3.8], [-17, 3.8], [-15.5, 2.3], [-12, 2.3], [-10, 4.0], [-7.5, 4.0], [-6, 2.2], [-4.2, 2.2], [-2.7, 0.7], [-1.0, 0.0],
    [1.0, 0.0], [2.4, -0.6], [3.6, -1.9], [6.0, -1.9], [7.6, -3.5], [11.0, -3.5], [12.6, -5.1], [16.0, -5.1], [17.6, -6.7], [26, -6.7],
  ];
  // split the path into two bundles around the pit so lanes never cross the hole
  const leftPath = basePath.slice(0, 10);
  const rightPath = basePath.slice(10);

  function offsetPolyline(pts, o) {
    const n = pts.length;
    const out = [];
    const seg = [];
    for (let i = 0; i < n - 1; i++) {
      const dx = pts[i + 1][0] - pts[i][0], dz = pts[i + 1][1] - pts[i][1];
      const l = Math.hypot(dx, dz) || 1;
      seg.push([-dz / l, dx / l]);
    }
    for (let i = 0; i < n; i++) {
      const a = seg[Math.max(0, i - 1)], b = seg[Math.min(seg.length - 1, i)];
      let mx = a[0] + b[0], mz = a[1] + b[1];
      const ml = Math.hypot(mx, mz) || 1;
      mx /= ml; mz /= ml;
      const dot = Math.max(0.4, mx * a[0] + mz * a[1]);
      const k = Math.min(o / dot, o * 2.4);
      out.push([pts[i][0] + mx * k, pts[i][1] + mz * k]);
    }
    return out;
  }

  const LANES = 12, SPACING = 0.135, RIB_W = 0.1, RIB_H = 0.075;
  const segs = [];
  [leftPath, rightPath].forEach((path, group) => {
    for (let lane = 0; lane < LANES; lane++) {
      const o = (lane - (LANES - 1) / 2) * SPACING;
      const pts = offsetPolyline(path, o);
      let s = 0;
      for (let i = 0; i < pts.length - 1; i++) {
        const dx = pts[i + 1][0] - pts[i][0], dz = pts[i + 1][1] - pts[i][1];
        const len = Math.hypot(dx, dz);
        if (len < 1e-4) continue;
        segs.push({
          mx: (pts[i][0] + pts[i + 1][0]) / 2, mz: (pts[i][1] + pts[i + 1][1]) / 2,
          len, ang: Math.atan2(-dz, dx), s, lane: lane + group * 3.3,
        });
        s += len;
      }
    }
  });

  const N = segs.length;
  const ribbonMat = new THREE.MeshStandardMaterial({ color: "#0b0a0a", roughness: 0.28, metalness: 0.9 });
  ribbonMat.onBeforeCompile = (sh) => {
    sh.uniforms.uReach = U.uReach;
    sh.vertexShader = sh.vertexShader
      .replace("#include <common>", "#include <common>\nvarying vec3 vWp;")
      .replace("#include <worldpos_vertex>", "#include <worldpos_vertex>\nvWp = (modelMatrix * instanceMatrix * vec4(transformed,1.0)).xyz;");
    sh.fragmentShader = sh.fragmentShader
      .replace("#include <common>", "#include <common>\nvarying vec3 vWp; uniform float uReach;")
      .replace("#include <clipping_planes_fragment>",
        `#include <clipping_planes_fragment>\n float dd = length(vWp.xz); if (dd > uReach + 0.2 || dd < ${R.toFixed(2)}) discard;`);
  };
  const ribbons = new THREE.InstancedMesh(new THREE.BoxGeometry(1, 1, 1), ribbonMat, N);
  const glowGeo = new THREE.PlaneGeometry(1, 1);
  glowGeo.rotateX(-Math.PI / 2);
  const aS = new Float32Array(N), aLen = new Float32Array(N), aLane = new Float32Array(N);
  const m4 = new THREE.Matrix4(), q = new THREE.Quaternion(), p = new THREE.Vector3(), sc = new THREE.Vector3();
  const up = new THREE.Vector3(0, 1, 0);
  const glowMats = [];
  segs.forEach((g, i) => {
    q.setFromAxisAngle(up, g.ang);
    p.set(g.mx, RIB_H / 2, g.mz);
    sc.set(g.len + RIB_W * 0.9, RIB_H, RIB_W);
    m4.compose(p, q, sc);
    ribbons.setMatrixAt(i, m4);
    aS[i] = g.s; aLen[i] = g.len; aLane[i] = g.lane;
  });
  ribbons.instanceMatrix.needsUpdate = true;
  scene.add(ribbons);

  glowGeo.setAttribute("aS", new THREE.InstancedBufferAttribute(aS, 1));
  glowGeo.setAttribute("aLen", new THREE.InstancedBufferAttribute(aLen, 1));
  glowGeo.setAttribute("aLane", new THREE.InstancedBufferAttribute(aLane, 1));
  const glowMat = new THREE.ShaderMaterial({
    transparent: true, depthWrite: false, blending: THREE.AdditiveBlending, uniforms: U,
    vertexShader: `
      attribute float aS; attribute float aLen; attribute float aLane;
      varying vec2 vUv; varying vec3 vW; varying float vS; varying float vLane;
      void main(){ vUv = uv; vec4 wp = modelMatrix*instanceMatrix*vec4(position,1.0); vW = wp.xyz;
        vS = aS + uv.x*aLen; vLane = aLane; gl_Position = projectionMatrix*viewMatrix*wp; }`,
    fragmentShader: `
      varying vec2 vUv; varying vec3 vW; varying float vS; varying float vLane;
      uniform float uTime; uniform float uReach; uniform float uGlow;
      void main(){
        float d = length(vW.xz);
        if (d < ${R.toFixed(2)}) discard;
        float reach = smoothstep(uReach, uReach-1.8, d);
        if (reach <= 0.0) discard;
        float v = sin(vS*0.42 - uTime*0.8 + vLane*2.1) * sin(vS*0.19 + uTime*0.35 + vLane*1.3);
        float b = smoothstep(-0.05, 0.75, v) + 0.06;
        b *= 0.25 + 1.3*exp(-d*0.09);
        float m = 1.0 - smoothstep(0.34, 0.5, abs(vUv.y-0.5));
        vec3 col = mix(vec3(1.0,0.58,0.38), vec3(1.0,0.86,0.72), clamp(b-0.55,0.,1.));
        gl_FragColor = vec4(col*b*m*reach*uGlow*1.9, 1.0);
      }`,
  });
  const glow = new THREE.InstancedMesh(glowGeo, glowMat, N);
  segs.forEach((g, i) => {
    q.setFromAxisAngle(up, g.ang);
    p.set(g.mx, RIB_H + 0.004, g.mz);
    sc.set(g.len + RIB_W * 0.5, 1, RIB_W * 0.9);
    m4.compose(p, q, sc);
    glow.setMatrixAt(i, m4);
  });
  glow.instanceMatrix.needsUpdate = true;
  glow.frustumCulled = false;
  ribbons.frustumCulled = false;
  scene.add(glow);

  /* Robot */
  const robot = new THREE.Group();
  scene.add(robot);

  const blackGloss = new THREE.MeshPhysicalMaterial({
    color: "#060505", metalness: 0.3, roughness: 0.4, clearcoat: 1, clearcoatRoughness: 0.4, envMapIntensity: 0.55,
  });
  const darkMetal = new THREE.MeshStandardMaterial({ color: "#14100e", metalness: 0.9, roughness: 0.32 });
  const copper = new THREE.MeshStandardMaterial({ color: "#e0953a", metalness: 1, roughness: 0.2, envMapIntensity: 1.8, emissive: "#8a4310", emissiveIntensity: 0.55 });
  const peachMetal = new THREE.MeshStandardMaterial({ color: "#e9b48a", metalness: 1, roughness: 0.22, envMapIntensity: 1.5 });
  const goldRing = new THREE.MeshStandardMaterial({ color: "#a9722e", metalness: 1, roughness: 0.25 });

  const HEAD_Y = 2.2, HEAD_R = 0.88;
  const head = new THREE.Group();
  head.position.y = HEAD_Y;
  robot.add(head);
  head.add(new THREE.Mesh(new THREE.SphereGeometry(HEAD_R, 96, 64), blackGloss));

  // eye (right side)
  const eye = new THREE.Group();
  const eDir = new THREE.Vector3(Math.sin(0.95), 0.12, Math.cos(0.95)).normalize();
  eye.position.copy(eDir).multiplyScalar(HEAD_R - 0.02);
  eye.lookAt(eDir.clone().multiplyScalar(5));
  const ring = new THREE.Mesh(new THREE.TorusGeometry(0.27, 0.055, 24, 64), new THREE.MeshStandardMaterial({ color: "#2b2118", metalness: 1, roughness: 0.28 }));
  const lens = new THREE.Mesh(
    new THREE.SphereGeometry(0.25, 48, 32),
    new THREE.MeshPhysicalMaterial({ color: "#020202", metalness: 0.2, roughness: 0.04, clearcoat: 1, clearcoatRoughness: 0.02, envMapIntensity: 2.2 })
  );
  lens.scale.z = 0.55; lens.position.z = 0.02;
  eye.add(ring, lens);
  head.add(eye);

  // pink LED
  const led = new THREE.Mesh(new THREE.SphereGeometry(0.065, 24, 16), new THREE.MeshBasicMaterial({ color: new THREE.Color(1.0, 0.45, 0.65).multiplyScalar(2.4) }));
  led.position.copy(new THREE.Vector3(Math.sin(0.12), 0.0, Math.cos(0.12))).multiplyScalar(HEAD_R + 0.005);
  head.add(led);

  // left arm / antenna tube
  const arm = new THREE.Group();
  const tube = new THREE.Mesh(new THREE.CylinderGeometry(0.14, 0.14, 1.05, 32), blackGloss);
  const cap = new THREE.Mesh(new THREE.CylinderGeometry(0.16, 0.16, 0.06, 32), darkMetal);
  cap.position.y = 0.52;
  const clamp = new THREE.Mesh(new THREE.BoxGeometry(0.26, 0.2, 0.3), darkMetal);
  clamp.position.y = -0.5;
  arm.add(tube, cap, clamp);
  arm.position.set(-1.38, -0.28, 0.25);
  arm.rotation.set(0.1, 0.0, 2.0);
  head.add(arm);

  // right bracket
  const bracket = new THREE.Mesh(new THREE.BoxGeometry(0.16, 0.34, 0.26), darkMetal);
  bracket.position.set(0.98, 0.18, -0.08);
  bracket.rotation.z = -0.2;
  head.add(bracket);

  // collar rings
  const rings = [
    { y: 1.28, r: 0.94, h: 0.14, m: blackGloss },
    { y: 1.12, r: 0.98, h: 0.12, m: darkMetal },
    { y: 0.99, r: 0.93, h: 0.08, m: goldRing },
    { y: 0.88, r: 0.96, h: 0.14, m: darkMetal },
  ];
  rings.forEach((o) => {
    const c = new THREE.Mesh(new THREE.CylinderGeometry(o.r, o.r * 0.99, o.h, 96), o.m);
    c.position.y = o.y;
    robot.add(c);
  });

  // copper body
  const body = new THREE.Mesh(new THREE.CylinderGeometry(0.93, 0.78, 0.78, 96), copper);
  body.position.y = 0.42;
  robot.add(body);
  [-1, 1].forEach((s) => {
    const panel = new THREE.Mesh(new THREE.BoxGeometry(0.46, 0.4, 0.09), peachMetal);
    const a = s * 0.78;
    panel.position.set(Math.sin(a) * 0.9, 0.5, Math.cos(a) * 0.9);
    panel.rotation.y = a;
    panel.rotation.x = 0.05;
    robot.add(panel);
  });
  const pelvis = new THREE.Mesh(new THREE.CylinderGeometry(0.62, 0.5, 0.35, 64), darkMetal);
  pelvis.position.y = -0.1;
  robot.add(pelvis);

  // legs
  [-0.5, 0.5].forEach((x) => {
    const leg = new THREE.Group();
    leg.position.set(x, 0, 0.05);
    const rod = new THREE.Mesh(new THREE.CylinderGeometry(0.11, 0.095, 3.4, 24), copper);
    rod.position.y = -1.9;
    const sleeve = new THREE.Mesh(new THREE.CylinderGeometry(0.15, 0.15, 0.8, 24), darkMetal);
    sleeve.position.y = -0.5;
    const knee = new THREE.Mesh(new THREE.CylinderGeometry(0.16, 0.16, 0.12, 24), goldRing);
    knee.position.y = -1.0; knee.rotation.z = Math.PI / 2;
    const bolt = new THREE.Mesh(new THREE.SphereGeometry(0.07, 16, 12), peachMetal);
    bolt.position.set(0, -1.0, 0.16);
    leg.add(rod, sleeve, knee, bolt);
    robot.add(leg);
  });

  /* Lights */
  const key = new THREE.DirectionalLight("#ffc9a0", 1.5);
  key.position.set(6, 9, 5);
  const rim = new THREE.DirectionalLight("#ff8fb8", 0.6);
  rim.position.set(-6, 4, -4);
  const hemi = new THREE.HemisphereLight("#443a38", "#050404", 0.5);
  const pitWarm = new THREE.PointLight("#ffb48a", 95, 9, 2);
  pitWarm.position.set(0, -1.6, 0.4);
  const pitPink = new THREE.PointLight("#ff4d9a", 10, 8, 2);
  pitPink.position.set(0, 0.6, -1.4);
  scene.add(key, rim, hemi, pitWarm, pitPink);

  /* Post processing */
  const composer = new EffectComposer(renderer);
  composer.addPass(new RenderPass(scene, camera));
  const bloom = new UnrealBloomPass(new THREE.Vector2(512, 512), 0.32, 0.55, 0.95);
  composer.addPass(bloom);
  composer.addPass(new OutputPass());

  /* Resize */
  function resize() {
    const w = canvas.clientWidth || window.innerWidth;
    const h = canvas.clientHeight || window.innerHeight;
    renderer.setSize(w, h, false);
    composer.setSize(w, h);
    const aspect = w / h;
    camera.aspect = aspect;
    const vfov = THREE.MathUtils.clamp(THREE.MathUtils.radToDeg(2 * Math.atan(0.404 / aspect)), 28, 50);
    camera.fov = vfov;
    camera.updateProjectionMatrix();
  }
  window.addEventListener("resize", resize);
  resize();

  window.addEventListener("pointermove", (e) => {
    mouse.x = (e.clientX / window.innerWidth) * 2 - 1;
    mouse.y = (e.clientY / window.innerHeight) * 2 - 1;
  });

  /* Theme */
  const cur = {
    bg: new THREE.Color(THEMES.dark.bg), floor: new THREE.Color(THEMES.dark.floor), ribbon: new THREE.Color(THEMES.dark.ribbon),
    glow: THEMES.dark.glow, bloom: THEMES.dark.bloom, env: THEMES.dark.env, hemi: THEMES.dark.hemi,
    exposure: THEMES.dark.exposure, rough: THEMES.dark.floorRough, spill: THEMES.dark.spill,
  };
  let themeName = document.documentElement.dataset.scene === "light" ? "light" : "dark";
  window.addEventListener("scene-change", (e) => { themeName = e.detail.index === 1 ? "light" : "dark"; });
  const tmp = new THREE.Color();
  function updateTheme(dt) {
    const T = THEMES[themeName];
    const k = 1 - Math.exp(-dt * 3.5);
    cur.bg.lerp(tmp.set(T.bg), k);
    cur.floor.lerp(tmp.set(T.floor), k);
    cur.ribbon.lerp(tmp.set(T.ribbon), k);
    for (const key of ["glow", "bloom", "env", "hemi", "exposure", "spill"]) cur[key] += (T[key] - cur[key]) * k;
    cur.rough += (T.floorRough - cur.rough) * k;
    floorMat.color.copy(cur.floor);
    floorMat.roughness = cur.rough;
    ribbonMat.color.copy(cur.ribbon);
    U.uGlow.value = cur.glow;
    U.uSpill.value = cur.spill;
    bloom.strength = cur.bloom;
    scene.environmentIntensity = cur.env;
    hemi.intensity = cur.hemi;
  }

  /* Intro + loop */
  let started = false, startT = 0, fade = 0;
  const startHero = () => { if (!started) { started = true; startT = performance.now() / 1000; } };
  window.addEventListener("hero-start", startHero);
  if (window.__heroStarted) startHero();
  setTimeout(startHero, 2500); // safety never stay black

  const ease = (x) => 1 - Math.pow(1 - THREE.MathUtils.clamp(x, 0, 1), 3);
  const clock = new THREE.Clock();
  let visible = false;

  function frame() {
    requestAnimationFrame(frame);
    const dt = Math.min(clock.getDelta(), 0.05);
    const t = clock.elapsedTime;
    U.uTime.value = t;

    const since = started ? performance.now() / 1000 - startT : -1;
    // intro fade in (0 to 0.5s) while traces grow outward from the pit (0.4 to 1.9s)
    fade = reduceMotion ? 1 : THREE.MathUtils.clamp(since / 0.5, 0, 1);
    const grow = reduceMotion ? 1 : ease((since - 0.4) / 1.5);
    U.uReach.value = started ? grow * 40 : 0;

    updateTheme(dt);
    scene.background.copy(cur.bg).multiplyScalar(fade);
    renderer.toneMappingExposure = cur.exposure * fade;

    // idle motion
    if (!reduceMotion) {
      robot.rotation.y = -0.1 + Math.sin(t * 0.55) * 0.5;
      robot.rotation.z = Math.sin(t * 0.8) * 0.025;
      robot.position.y = -0.22 + Math.sin(t * 1.1) * 0.04;
      head.rotation.y = Math.sin(t * 0.9 + 1.0) * 0.08;
      pitWarm.intensity = 95 + Math.sin(t * 2.3) * 8;
    }

    // camera with soft parallax
    mouse.sx += (mouse.x - mouse.sx) * 0.04;
    mouse.sy += (mouse.y - mouse.sy) * 0.04;
    camera.position.copy(target).addScaledVector(camDir, camDist);
    camera.position.x += mouse.sx * 0.6;
    camera.position.y += -mouse.sy * 0.35;
    camera.lookAt(target);

    composer.render();
    if (!visible && started && fade > 0) {
      visible = true;
      canvas.classList.add("is-ready");
      window.dispatchEvent(new CustomEvent("scene-ready"));
    }
  }
  frame();
}

init();
