import { useEffect, useMemo, useRef } from "react";
import { useFrame, useThree } from "@react-three/fiber";
import * as THREE from "three";
import {
  LineBasicNodeMaterial,
  MeshBasicNodeMaterial,
  RenderPipeline,
  type WebGPURenderer,
} from "three/webgpu";
import { color, mix, normalWorld, pass } from "three/tsl";
import { bloom } from "three/addons/tsl/display/BloomNode.js";
import { graphBuffers, setGraphHover } from "../graph/GraphBuffers";
import {
  useAuditorStore,
  type ResolvedTheme,
  type SpatialViewMode,
} from "../store/useAuditorStore";

const MORPH_DURATION_SEC = 0.4;

export interface ProjectedLabel {
  index: number;
  x: number;
  y: number;
  isRoot: boolean;
}

interface DampedCameraRig {
  // Current smoothed values
  yaw: number;
  pitch: number;
  distance: number;
  targetX: number;
  targetY: number;
  targetZ: number;
  // Desired target values
  goalYaw: number;
  goalPitch: number;
  goalDistance: number;
  goalTargetX: number;
  goalTargetY: number;
  goalTargetZ: number;
  // Pointer interaction state
  mode: "none" | "orbit" | "pan";
  downX: number;
  downY: number;
  lastX: number;
  lastY: number;
  dragMoved: boolean;
}

interface GraphSceneProps {
  viewMode: SpatialViewMode;
  theme: ResolvedTheme;
  autoRotate: boolean;
  onSelectNode: (index: number | null) => void;
  onHoverNode: (index: number | null, clientX: number, clientY: number) => void;
  onProjectedLabels: (labels: ProjectedLabel[]) => void;
}

export function GraphScene({
  viewMode,
  theme,
  autoRotate,
  onSelectNode,
  onHoverNode,
  onProjectedLabels,
}: GraphSceneProps) {
  const { gl, scene, size, set } = useThree();
  const setFps = useAuditorStore((s) => s.setFps);

  const rootGroupRef = useRef<THREE.Group>(null);
  const instancedRef = useRef<THREE.InstancedMesh | null>(null);
  const linesRef = useRef<THREE.LineSegments | null>(null);
  const pipelineRef = useRef<RenderPipeline | null>(null);
  const activeCameraRef = useRef<THREE.Camera | null>(null);

  const perspCamRef = useRef<THREE.PerspectiveCamera | null>(null);
  const orthoCamRef = useRef<THREE.OrthographicCamera | null>(null);

  const loadedRevisionRef = useRef<number>(-1);
  const appliedHighlightRevRef = useRef<number>(-1);
  const lastFlySeqRef = useRef<number>(0);
  const lastResetSeqRef = useRef<number>(0);
  const morphProgressRef = useRef<number>(viewMode === "2d" ? 1 : 0);
  const lastAppliedMorphRef = useRef<number>(-1);

  const autoRotateRef = useRef(autoRotate);
  autoRotateRef.current = autoRotate;
  const themeRef = useRef<ResolvedTheme>(theme);
  themeRef.current = theme;
  const onSelectRef = useRef(onSelectNode);
  onSelectRef.current = onSelectNode;
  const onHoverRef = useRef(onHoverNode);
  onHoverRef.current = onHoverNode;
  const onLabelsRef = useRef(onProjectedLabels);
  onLabelsRef.current = onProjectedLabels;

  const fpsAccRef = useRef({ frames: 0, elapsed: 0 });
  const labelAccRef = useRef(0);
  const lastHoverCheckRef = useRef(0);
  const lastHoveredIdxRef = useRef<number | null>(null);
  const projVecRef = useRef(new THREE.Vector3());

  const rigRef = useRef<DampedCameraRig>({
    yaw: 0.45,
    pitch: 0.32,
    distance: 46,
    targetX: 0,
    targetY: 0,
    targetZ: 0,
    goalYaw: 0.45,
    goalPitch: 0.32,
    goalDistance: 46,
    goalTargetX: 0,
    goalTargetY: 0,
    goalTargetZ: 0,
    mode: "none",
    downX: 0,
    downY: 0,
    lastX: 0,
    lastY: 0,
    dragMoved: false,
  });

  // Reusable scratch objects (zero per-frame allocations)
  const dummyMatrixRef = useRef(new THREE.Matrix4());
  const dummyPosRef = useRef(new THREE.Vector3());
  const dummyQuatRef = useRef(new THREE.Quaternion());
  const dummyScaleRef = useRef(new THREE.Vector3());
  const dummyColorRef = useRef(new THREE.Color());
  const dummyHslRef = useRef({ h: 0, s: 0, l: 0 });
  const raycasterRef = useRef(new THREE.Raycaster());
  const pointerNdcRef = useRef(new THREE.Vector2());
  const rightVecRef = useRef(new THREE.Vector3());
  const upVecRef = useRef(new THREE.Vector3());
  const activePointersRef = useRef<Map<number, { x: number; y: number }>>(
    new Map()
  );
  const pinchStateRef = useRef<{
    lastDist: number;
    lastMidX: number;
    lastMidY: number;
    hadPinch: boolean;
  }>({ lastDist: 0, lastMidX: 0, lastMidY: 0, hadPinch: false });
  const gamepadBtnPrevRef = useRef<{ b: boolean; y: boolean }>({
    b: false,
    y: false,
  });

  useEffect(() => {
    scene.background = new THREE.Color(
      theme === "light" ? "#e4edf8" : "#040917"
    );
  }, [scene, theme]);

  // TSL procedural holographic sky dome material adapting to Dark / Light theme
  const backdropMaterial = useMemo(() => {
    const mat = new MeshBasicNodeMaterial({
      side: THREE.BackSide,
      depthWrite: false,
      fog: false,
    });
    const yFactor = normalWorld.y.abs().clamp(0, 1);
    const horizonGlow = color(theme === "light" ? "#c7dbf2" : "#0c2142");
    const deepSpace = color(theme === "light" ? "#eaf1fa" : "#030712");
    mat.colorNode = mix(horizonGlow, deepSpace, yFactor.pow(0.7));
    return mat;
  }, [theme]);

  // Subtle ambient JARVIS spatial telemetry dust field
  const dustGeometry = useMemo(() => {
    const count = 420;
    const positions = new Float32Array(count * 3);
    let seed = 0x51a7f3;
    const nextRand = () => {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      return seed / 0xffffffff;
    };
    for (let i = 0; i < count; i++) {
      const r = 45 + nextRand() * 145;
      const theta = nextRand() * Math.PI * 2;
      const phi = Math.acos(2 * nextRand() - 1);
      positions[i * 3] = r * Math.sin(phi) * Math.cos(theta);
      positions[i * 3 + 1] = r * Math.cos(phi);
      positions[i * 3 + 2] = r * Math.sin(phi) * Math.sin(theta);
    }
    const geo = new THREE.BufferGeometry();
    geo.setAttribute("position", new THREE.BufferAttribute(positions, 3));
    return geo;
  }, []);

  useEffect(() => {
    return () => {
      backdropMaterial.dispose();
      dustGeometry.dispose();
    };
  }, [backdropMaterial, dustGeometry]);

  // Initialize Perspective + Orthographic cameras
  useEffect(() => {
    const aspect = Math.max(size.width / Math.max(size.height, 1), 0.1);
    if (!perspCamRef.current) {
      perspCamRef.current = new THREE.PerspectiveCamera(50, aspect, 0.1, 3000);
      perspCamRef.current.position.set(0, 14, 46);
    } else {
      perspCamRef.current.aspect = aspect;
      perspCamRef.current.updateProjectionMatrix();
    }

    const halfH =
      rigRef.current.distance * Math.tan(THREE.MathUtils.degToRad(25));
    const halfW = halfH * aspect;
    if (!orthoCamRef.current) {
      orthoCamRef.current = new THREE.OrthographicCamera(
        -halfW,
        halfW,
        halfH,
        -halfH,
        -800,
        3000
      );
      orthoCamRef.current.position.set(0, 0, 140);
    } else {
      orthoCamRef.current.left = -halfW;
      orthoCamRef.current.right = halfW;
      orthoCamRef.current.top = halfH;
      orthoCamRef.current.bottom = -halfH;
      orthoCamRef.current.updateProjectionMatrix();
    }

    const targetCam =
      viewMode === "2d" ? orthoCamRef.current : perspCamRef.current;
    activeCameraRef.current = targetCam;
    set({ camera: targetCam });
  }, [size.width, size.height, viewMode, set]);

  // Configure TSL RenderPipeline + bloom()
  useEffect(() => {
    const renderer = gl as unknown as WebGPURenderer;
    const cam = activeCameraRef.current;
    if (!renderer || !cam) return;

    try {
      const pipeline = new RenderPipeline(renderer);
      const scenePass = pass(scene, cam);
      const scenePassColor = scenePass.getTextureNode("output");
      if (theme === "light") {
        // Crisp clean blueprint output in Light mode without washing out bright backgrounds
        pipeline.outputNode = scenePassColor;
      } else {
        const bloomPass = bloom(scenePassColor, 0.48, 0.38, 0.4);
        pipeline.outputNode = scenePassColor.add(bloomPass);
      }
      pipelineRef.current = pipeline;
    } catch (err) {
      console.warn("TSL RenderPipeline init failed, using direct render:", err);
      pipelineRef.current = null;
    }

    return () => {
      pipelineRef.current = null;
    };
  }, [gl, scene, viewMode, theme, size.width, size.height]);

  // Generous screen-space nearest-node picker (18px hit radius) with raycast fast-path
  // so hovering and clicking even small dots feels effortless and responsive.
  const pickInstanceAt = (clientX: number, clientY: number): number | null => {
    const imesh = instancedRef.current;
    const cam = activeCameraRef.current;
    const dom = gl.domElement;
    const { nodeCount, positions3D } = graphBuffers;
    if (!imesh || !cam || !dom || nodeCount === 0) return null;

    const rect = dom.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) return null;

    const localX = clientX - rect.left;
    const localY = clientY - rect.top;

    // 1. Direct exact mesh hit fast-path
    pointerNdcRef.current.set(
      (localX / rect.width) * 2 - 1,
      -(localY / rect.height) * 2 + 1
    );
    raycasterRef.current.setFromCamera(pointerNdcRef.current, cam);
    const hits = raycasterRef.current.intersectObject(imesh, false);
    if (hits.length > 0 && typeof hits[0].instanceId === "number") {
      return hits[0].instanceId;
    }

    // 2. Screen-space proximity snap (18px radius, closest depth wins)
    const zScale = 1 - morphProgressRef.current;
    const maxRadiusSq = 18 * 18;
    const v = projVecRef.current;
    let bestIdx: number | null = null;
    let bestZ = Infinity;

    for (let i = 0; i < nodeCount; i++) {
      const i3 = i * 3;
      v.set(positions3D[i3], positions3D[i3 + 1], positions3D[i3 + 2] * zScale);
      v.project(cam);
      if (v.z < -1 || v.z > 1) continue;

      const sx = (v.x * 0.5 + 0.5) * rect.width;
      const sy = (-v.y * 0.5 + 0.5) * rect.height;
      const dx = sx - localX;
      const dy = sy - localY;
      const distSq = dx * dx + dy * dy;
      if (distSq <= maxRadiusSq && v.z < bestZ) {
        bestZ = v.z;
        bestIdx = i;
      }
    }

    return bestIdx;
  };

  // Silky damped mouse + multi-touch (pinch zoom / 2-finger pan / tap) navigation
  useEffect(() => {
    const dom = gl.domElement;
    if (!dom) return;

    dom.style.touchAction = "none";

    const applyPanDelta = (dx: number, dy: number) => {
      const rig = rigRef.current;
      const panScale = rig.goalDistance * 0.0017;
      if (morphProgressRef.current > 0.5) {
        rig.goalTargetX -= dx * panScale;
        rig.goalTargetY += dy * panScale;
      } else if (perspCamRef.current) {
        perspCamRef.current.updateMatrixWorld();
        rightVecRef.current
          .setFromMatrixColumn(perspCamRef.current.matrixWorld, 0)
          .multiplyScalar(-dx * panScale);
        upVecRef.current
          .setFromMatrixColumn(perspCamRef.current.matrixWorld, 1)
          .multiplyScalar(dy * panScale);
        rig.goalTargetX += rightVecRef.current.x + upVecRef.current.x;
        rig.goalTargetY += rightVecRef.current.y + upVecRef.current.y;
        rig.goalTargetZ += rightVecRef.current.z + upVecRef.current.z;
      }
    };

    const onContextMenu = (e: MouseEvent) => e.preventDefault();

    const onPointerDown = (e: PointerEvent) => {
      const rig = rigRef.current;
      const pointers = activePointersRef.current;
      pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });

      try {
        dom.setPointerCapture(e.pointerId);
      } catch {
        // Ignore if capture is unsupported
      }

      if (pointers.size === 2) {
        const pts = Array.from(pointers.values());
        pinchStateRef.current = {
          lastDist: Math.hypot(pts[1].x - pts[0].x, pts[1].y - pts[0].y),
          lastMidX: (pts[0].x + pts[1].x) * 0.5,
          lastMidY: (pts[0].y + pts[1].y) * 0.5,
          hadPinch: true,
        };
        rig.dragMoved = true;
        rig.mode = "pan";
        return;
      }

      if (pointers.size === 1) {
        pinchStateRef.current.hadPinch = false;
        rig.downX = e.clientX;
        rig.downY = e.clientY;
        rig.lastX = e.clientX;
        rig.lastY = e.clientY;
        rig.dragMoved = false;

        const isPan =
          e.button === 2 ||
          e.button === 1 ||
          e.shiftKey ||
          morphProgressRef.current > 0.5;
        rig.mode = isPan ? "pan" : "orbit";
      }
    };

    const onPointerMove = (e: PointerEvent) => {
      const rig = rigRef.current;
      const pointers = activePointersRef.current;

      if (pointers.has(e.pointerId)) {
        pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });

        // 2-finger pinch zoom + 2-finger pan (touchscreen / Legion Go)
        if (pointers.size >= 2) {
          const pts = Array.from(pointers.values());
          const dist = Math.hypot(pts[1].x - pts[0].x, pts[1].y - pts[0].y);
          const midX = (pts[0].x + pts[1].x) * 0.5;
          const midY = (pts[0].y + pts[1].y) * 0.5;
          const pinch = pinchStateRef.current;

          if (pinch.lastDist > 4 && dist > 4) {
            const zoomRatio = pinch.lastDist / dist;
            rig.goalDistance = Math.max(
              4.5,
              Math.min(340, rig.goalDistance * zoomRatio)
            );
          }

          applyPanDelta(midX - pinch.lastMidX, midY - pinch.lastMidY);

          pinch.lastDist = dist;
          pinch.lastMidX = midX;
          pinch.lastMidY = midY;
          pinch.hadPinch = true;
          rig.dragMoved = true;
          return;
        }

        // Single-pointer orbit / pan
        if (rig.mode !== "none") {
          const dx = e.clientX - rig.lastX;
          const dy = e.clientY - rig.lastY;
          rig.lastX = e.clientX;
          rig.lastY = e.clientY;

          const tapTolerance = e.pointerType === "touch" ? 12 : 4;
          if (
            Math.abs(e.clientX - rig.downX) > tapTolerance ||
            Math.abs(e.clientY - rig.downY) > tapTolerance
          ) {
            rig.dragMoved = true;
          }

          if (rig.mode === "pan") {
            applyPanDelta(dx, dy);
          } else {
            const orbitSpeed = e.pointerType === "touch" ? 0.0085 : 0.0065;
            rig.goalYaw -= dx * orbitSpeed;
            rig.goalPitch = Math.max(
              -1.48,
              Math.min(1.48, rig.goalPitch + dy * orbitSpeed)
            );
          }
          return;
        }
      }

      // Mouse hover picking (throttled ~25ms so 10k nodes stay at 60 FPS)
      if (e.pointerType === "touch") return;
      const now = performance.now();
      if (now - lastHoverCheckRef.current < 25) return;
      lastHoverCheckRef.current = now;

      const hitIdx = pickInstanceAt(e.clientX, e.clientY);
      if (hitIdx !== lastHoveredIdxRef.current) {
        lastHoveredIdxRef.current = hitIdx;
        dom.style.cursor = hitIdx !== null ? "pointer" : "grab";
        setGraphHover(hitIdx);
        onHoverRef.current(hitIdx, e.clientX, e.clientY);
      } else if (hitIdx !== null) {
        onHoverRef.current(hitIdx, e.clientX, e.clientY);
      }
    };

    const onPointerUpOrCancel = (e: PointerEvent) => {
      const rig = rigRef.current;
      const pointers = activePointersRef.current;
      const wasActive = pointers.delete(e.pointerId);

      if (pointers.size === 1) {
        // Smooth handoff when lifting one finger from a 2-finger pinch
        const remaining = Array.from(pointers.values())[0];
        rig.lastX = remaining.x;
        rig.lastY = remaining.y;
        return;
      }

      if (pointers.size === 0) {
        const wasTap =
          wasActive &&
          e.type === "pointerup" &&
          !rig.dragMoved &&
          !pinchStateRef.current.hadPinch &&
          (e.pointerType === "touch" || e.button === 0);

        rig.mode = "none";
        pinchStateRef.current.hadPinch = false;

        if (wasTap) {
          const hitIdx = pickInstanceAt(e.clientX, e.clientY);
          onSelectRef.current(hitIdx);
        }
      }
    };

    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const factor = Math.exp(e.deltaY * 0.0011);
      rigRef.current.goalDistance = Math.max(
        4.5,
        Math.min(340, rigRef.current.goalDistance * factor)
      );
    };

    dom.addEventListener("contextmenu", onContextMenu);
    dom.addEventListener("pointerdown", onPointerDown);
    window.addEventListener("pointermove", onPointerMove);
    window.addEventListener("pointerup", onPointerUpOrCancel);
    window.addEventListener("pointercancel", onPointerUpOrCancel);
    dom.addEventListener("wheel", onWheel, { passive: false });

    return () => {
      dom.removeEventListener("contextmenu", onContextMenu);
      dom.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("pointerup", onPointerUpOrCancel);
      window.removeEventListener("pointercancel", onPointerUpOrCancel);
      dom.removeEventListener("wheel", onWheel);
    };
  }, [gl]);

  // Cleanup GPU resources on unmount
  useEffect(() => {
    return () => {
      if (instancedRef.current) {
        instancedRef.current.geometry.dispose();
        (instancedRef.current.material as THREE.Material).dispose();
      }
      if (linesRef.current) {
        linesRef.current.geometry.dispose();
        (linesRef.current.material as THREE.Material).dispose();
      }
    };
  }, []);

  /** Applies selection, hover glow, and ancestor/downstream isolation colors directly to GPU buffers. */
  const applyHighlightColors = () => {
    const imesh = instancedRef.current;
    const {
      nodeCount,
      edgeCount,
      colors,
      edges,
      selectedIndex,
      hoveredIndex,
      ancestorSet,
      downstreamSet,
    } = graphBuffers;
    if (!imesh || nodeCount === 0) return;

    const isLight = themeRef.current === "light";
    const color = dummyColorRef.current;
    const hsl = dummyHslRef.current;
    const hasSelection = selectedIndex !== null;

    for (let i = 0; i < nodeCount; i++) {
      if (isLight) {
        if (i === selectedIndex) {
          color.setHex(0x0f172a); // Deep obsidian focal highlight
        } else if (i === hoveredIndex) {
          color.setHex(0x1d4ed8); // Electric cobalt hover highlight
        } else if (!hasSelection) {
          color.setHex(colors[i]);
          color.getHSL(hsl);
          color.setHSL(
            hsl.h,
            Math.min(1, hsl.s * 1.15),
            Math.min(0.42, Math.max(0.24, hsl.l * 0.68))
          );
        } else if (ancestorSet.has(i)) {
          color.setHex(0xb45309); // Deep burnt amber ancestor path
        } else if (downstreamSet.has(i)) {
          color.setHex(0x0e7490); // Deep ocean teal downstream chain
        } else {
          color.setHex(0x94a3b8); // Soft blueprint mist for unrelated nodes
        }
      } else {
        if (i === selectedIndex) {
          color.setHex(0xffffff).multiplyScalar(1.75);
        } else if (i === hoveredIndex) {
          color.setHex(0xffffff).multiplyScalar(1.65);
        } else if (!hasSelection) {
          color.setHex(colors[i]).multiplyScalar(1.32);
        } else if (ancestorSet.has(i)) {
          color.setHex(0xfbbf24).multiplyScalar(1.55); // Gold ancestor path
        } else if (downstreamSet.has(i)) {
          color.setHex(0x22d3ee).multiplyScalar(1.4); // Cyan transitive chain
        } else {
          color.setHex(colors[i]).multiplyScalar(0.14); // Dim unrelated nodes
        }
      }
      imesh.setColorAt(i, color);
    }
    if (imesh.instanceColor) {
      imesh.instanceColor.needsUpdate = true;
    }

    if (linesRef.current && edgeCount > 0) {
      const mat = linesRef.current.material as LineBasicNodeMaterial;
      const hasHoverOnly = !hasSelection && hoveredIndex !== null;
      if (isLight) {
        mat.opacity = hasSelection
          ? 0.84
          : hasHoverOnly
            ? 0.56
            : edgeCount > 1200
              ? 0.14
              : edgeCount > 300
                ? 0.22
                : 0.36;
      } else {
        mat.opacity = hasSelection
          ? 0.78
          : hasHoverOnly
            ? 0.48
            : edgeCount > 1200
              ? 0.055
              : edgeCount > 300
                ? 0.11
                : 0.22;
      }
      const colorAttr = linesRef.current.geometry.getAttribute(
        "color"
      ) as THREE.BufferAttribute | undefined;
      if (colorAttr) {
        const arr = colorAttr.array as Float32Array;
        for (let e = 0; e < edgeCount; e++) {
          const src = edges[e * 2];
          const dst = edges[e * 2 + 1];
          let r = isLight ? 0.12 : 0.22;
          let g = isLight ? 0.23 : 0.74;
          let b = isLight ? 0.37 : 0.97;

          if (hasSelection) {
            const onAncestor =
              ancestorSet.has(src) &&
              (ancestorSet.has(dst) || dst === selectedIndex);
            const onDownstream =
              (src === selectedIndex || downstreamSet.has(src)) &&
              downstreamSet.has(dst);

            if (onAncestor) {
              r = isLight ? 0.85 : 1.0;
              g = isLight ? 0.47 : 0.82;
              b = isLight ? 0.02 : 0.22;
            } else if (onDownstream) {
              r = isLight ? 0.03 : 0.16;
              g = isLight ? 0.57 : 0.92;
              b = isLight ? 0.7 : 1.0;
            } else {
              r = isLight ? 0.78 : 0.04;
              g = isLight ? 0.84 : 0.09;
              b = isLight ? 0.91 : 0.18;
            }
          } else if (hasHoverOnly) {
            if (src === hoveredIndex || dst === hoveredIndex) {
              r = isLight ? 0.11 : 0.35;
              g = isLight ? 0.31 : 0.96;
              b = isLight ? 0.85 : 1.0;
            } else {
              r = isLight ? 0.7 : 0.07;
              g = isLight ? 0.78 : 0.18;
              b = isLight ? 0.88 : 0.32;
            }
          }

          const out = e * 6;
          arr[out] = r;
          arr[out + 1] = g;
          arr[out + 2] = b;
          arr[out + 3] = r;
          arr[out + 4] = g;
          arr[out + 5] = b;
        }
        colorAttr.needsUpdate = true;
      }
    }
  };

  // Re-tint nodes and edges immediately when toggling Dark <-> Light theme
  useEffect(() => {
    applyHighlightColors();
  }, [theme]);

  const rebuildGraphMeshes = () => {
    const group = rootGroupRef.current;
    if (!group) return;

    if (instancedRef.current) {
      group.remove(instancedRef.current);
      instancedRef.current.geometry.dispose();
      (instancedRef.current.material as THREE.Material).dispose();
      instancedRef.current = null;
    }
    if (linesRef.current) {
      group.remove(linesRef.current);
      linesRef.current.geometry.dispose();
      (linesRef.current.material as THREE.Material).dispose();
      linesRef.current = null;
    }

    const { nodeCount, edgeCount, positions3D, radii, edges } = graphBuffers;
    if (nodeCount === 0) return;

    // 1. Single-draw-call native THREE.InstancedMesh (WebGPURenderer + TSL native)
    const nodeGeo = new THREE.IcosahedronGeometry(1, 1);
    const nodeMat = new MeshBasicNodeMaterial({
      color: new THREE.Color("#ffffff"),
      toneMapped: false,
    });

    const imesh = new THREE.InstancedMesh(nodeGeo, nodeMat, nodeCount);
    imesh.frustumCulled = false;

    const zScale = 1 - morphProgressRef.current;
    const mat4 = dummyMatrixRef.current;
    const pos = dummyPosRef.current;
    const quat = dummyQuatRef.current;
    const scale = dummyScaleRef.current;

    let maxExtent = 10;
    for (let i = 0; i < nodeCount; i++) {
      const i3 = i * 3;
      const x = positions3D[i3];
      const y = positions3D[i3 + 1];
      const z = positions3D[i3 + 2] * zScale;
      pos.set(x, y, z);
      scale.setScalar(radii[i]);
      mat4.compose(pos, quat, scale);
      imesh.setMatrixAt(i, mat4);

      const dist = Math.hypot(x, y, z);
      if (dist > maxExtent) maxExtent = dist;
    }
    imesh.instanceMatrix.needsUpdate = true;
    imesh.computeBoundingSphere();

    group.add(imesh);
    instancedRef.current = imesh;

    // 2. Single-draw-call LineSegments batch with vertex colors for chain highlighting
    if (edgeCount > 0) {
      const edgePositions = new Float32Array(edgeCount * 6);
      const edgeColors = new Float32Array(edgeCount * 6);
      for (let e = 0; e < edgeCount; e++) {
        const src = edges[e * 2] * 3;
        const dst = edges[e * 2 + 1] * 3;
        const out = e * 6;
        edgePositions[out] = positions3D[src];
        edgePositions[out + 1] = positions3D[src + 1];
        edgePositions[out + 2] = positions3D[src + 2] * zScale;
        edgePositions[out + 3] = positions3D[dst];
        edgePositions[out + 4] = positions3D[dst + 1];
        edgePositions[out + 5] = positions3D[dst + 2] * zScale;
      }

      const lineGeo = new THREE.BufferGeometry();
      lineGeo.setAttribute(
        "position",
        new THREE.BufferAttribute(edgePositions, 3)
      );
      lineGeo.setAttribute("color", new THREE.BufferAttribute(edgeColors, 3));

      const lineMat = new LineBasicNodeMaterial({
        vertexColors: true,
        transparent: true,
        opacity: edgeCount > 1200 ? 0.055 : edgeCount > 300 ? 0.11 : 0.22,
        depthWrite: false,
      });

      const lineSegments = new THREE.LineSegments(lineGeo, lineMat);
      lineSegments.frustumCulled = false;
      group.add(lineSegments);
      linesRef.current = lineSegments;
    }

    // Fit camera cleanly to graph bounding extent
    const rig = rigRef.current;
    rig.goalDistance = Math.max(26, Math.min(180, maxExtent * 2.15));
    rig.goalTargetX = 0;
    rig.goalTargetY = 0;
    rig.goalTargetZ = 0;
    lastAppliedMorphRef.current = morphProgressRef.current;
    appliedHighlightRevRef.current = -1;
    applyHighlightColors();
    appliedHighlightRevRef.current = graphBuffers.highlightRevision;
  };

  // Main render loop (priority 1 takes over rendering for TSL RenderPipeline)
  useFrame((_, delta) => {
    const dt = Math.min(delta, 0.1);
    const rig = rigRef.current;

    // 1. Rebuild GPU buffers when a new binary Channel frame arrives
    if (loadedRevisionRef.current !== graphBuffers.revision) {
      loadedRevisionRef.current = graphBuffers.revision;
      rebuildGraphMeshes();
    }

    // 2. Apply selection / chain highlight colors when selection changes
    if (appliedHighlightRevRef.current !== graphBuffers.highlightRevision) {
      appliedHighlightRevRef.current = graphBuffers.highlightRevision;
      applyHighlightColors();
    }

    // 3. Handle imperative Fly-To-Node and Reset-Camera requests
    if (lastFlySeqRef.current !== graphBuffers.flyToSeq) {
      lastFlySeqRef.current = graphBuffers.flyToSeq;
      const idx = graphBuffers.flyToNodeIndex;
      if (idx !== null && idx >= 0 && idx < graphBuffers.nodeCount) {
        const zScale = 1 - morphProgressRef.current;
        rig.goalTargetX = graphBuffers.positions3D[idx * 3];
        rig.goalTargetY = graphBuffers.positions3D[idx * 3 + 1];
        rig.goalTargetZ = graphBuffers.positions3D[idx * 3 + 2] * zScale;
        rig.goalDistance = Math.min(rig.goalDistance, 18);
      }
    }

    if (lastResetSeqRef.current !== graphBuffers.resetCameraSeq) {
      lastResetSeqRef.current = graphBuffers.resetCameraSeq;
      rig.goalTargetX = 0;
      rig.goalTargetY = 0;
      rig.goalTargetZ = 0;
      rig.goalYaw = 0.45;
      rig.goalPitch = 0.32;
      rig.goalDistance = graphBuffers.nodeCount > 2000 ? 85 : 46;
    }

    // 4. Smooth 400ms 3D <-> 2D Z-axis morph inside the single coordinate buffer
    const targetMorph = viewMode === "2d" ? 1 : 0;
    if (Math.abs(morphProgressRef.current - targetMorph) > 0.001) {
      const step = dt / MORPH_DURATION_SEC;
      if (morphProgressRef.current < targetMorph) {
        morphProgressRef.current = Math.min(
          targetMorph,
          morphProgressRef.current + step
        );
      } else {
        morphProgressRef.current = Math.max(
          targetMorph,
          morphProgressRef.current - step
        );
      }
    } else {
      morphProgressRef.current = targetMorph;
    }

    const t = morphProgressRef.current;
    const eased = t * t * (3 - 2 * t);
    if (
      Math.abs(eased - lastAppliedMorphRef.current) > 0.0005 &&
      instancedRef.current &&
      graphBuffers.nodeCount > 0
    ) {
      lastAppliedMorphRef.current = eased;
      const zScale = 1 - eased;
      const { nodeCount, edgeCount, positions3D, radii, edges } = graphBuffers;
      const imesh = instancedRef.current;
      const mat4 = dummyMatrixRef.current;
      const pos = dummyPosRef.current;
      const quat = dummyQuatRef.current;
      const scale = dummyScaleRef.current;

      for (let i = 0; i < nodeCount; i++) {
        const i3 = i * 3;
        pos.set(
          positions3D[i3],
          positions3D[i3 + 1],
          positions3D[i3 + 2] * zScale
        );
        scale.setScalar(radii[i]);
        mat4.compose(pos, quat, scale);
        imesh.setMatrixAt(i, mat4);
      }
      imesh.instanceMatrix.needsUpdate = true;

      if (linesRef.current && edgeCount > 0) {
        const attr = linesRef.current.geometry.getAttribute(
          "position"
        ) as THREE.BufferAttribute;
        const arr = attr.array as Float32Array;
        for (let e = 0; e < edgeCount; e++) {
          const src = edges[e * 2] * 3;
          const dst = edges[e * 2 + 1] * 3;
          const out = e * 6;
          arr[out + 2] = positions3D[src + 2] * zScale;
          arr[out + 5] = positions3D[dst + 2] * zScale;
        }
        attr.needsUpdate = true;
      }
    }

    // 5. Legion Go / XInput Gamepad polling (Left Stick = Pan, Right Stick = Orbit, LT/RT = Zoom)
    if (typeof navigator !== "undefined" && navigator.getGamepads) {
      const pads = navigator.getGamepads();
      const pad = pads.find((p) => p && p.connected);
      if (pad) {
        const deadzone = (v: number) => (Math.abs(v) > 0.14 ? v : 0);
        const lx = deadzone(pad.axes[0] ?? 0);
        const ly = deadzone(pad.axes[1] ?? 0);
        const rx = deadzone(pad.axes[2] ?? 0);
        const ry = deadzone(pad.axes[3] ?? 0);

        if (rx !== 0 || ry !== 0) {
          rig.goalYaw -= rx * 1.9 * dt;
          rig.goalPitch = Math.max(
            -1.48,
            Math.min(1.48, rig.goalPitch + ry * 1.5 * dt)
          );
        }

        if (lx !== 0 || ly !== 0) {
          const panSpeed = rig.goalDistance * 0.65 * dt;
          if (morphProgressRef.current > 0.5) {
            rig.goalTargetX += lx * panSpeed;
            rig.goalTargetY -= ly * panSpeed;
          } else if (perspCamRef.current) {
            perspCamRef.current.updateMatrixWorld();
            rightVecRef.current
              .setFromMatrixColumn(perspCamRef.current.matrixWorld, 0)
              .multiplyScalar(lx * panSpeed);
            upVecRef.current
              .setFromMatrixColumn(perspCamRef.current.matrixWorld, 1)
              .multiplyScalar(-ly * panSpeed);
            rig.goalTargetX += rightVecRef.current.x + upVecRef.current.x;
            rig.goalTargetY += rightVecRef.current.y + upVecRef.current.y;
            rig.goalTargetZ += rightVecRef.current.z + upVecRef.current.z;
          }
        }

        const lt = pad.buttons[6]?.value ?? 0;
        const rt = pad.buttons[7]?.value ?? 0;
        const zoomDelta = lt - rt;
        if (Math.abs(zoomDelta) > 0.08) {
          rig.goalDistance = Math.max(
            4.5,
            Math.min(340, rig.goalDistance * Math.exp(zoomDelta * 1.6 * dt))
          );
        }

        // B button (index 1) clears selection; Y button (index 3) resets camera
        const bPressed = Boolean(pad.buttons[1]?.pressed);
        const yPressed = Boolean(pad.buttons[3]?.pressed);
        if (bPressed && !gamepadBtnPrevRef.current.b) {
          onSelectRef.current(null);
        }
        if (yPressed && !gamepadBtnPrevRef.current.y) {
          rig.goalTargetX = 0;
          rig.goalTargetY = 0;
          rig.goalTargetZ = 0;
          rig.goalYaw = 0.45;
          rig.goalPitch = 0.32;
          rig.goalDistance = graphBuffers.nodeCount > 2000 ? 85 : 46;
        }
        gamepadBtnPrevRef.current.b = bPressed;
        gamepadBtnPrevRef.current.y = yPressed;
      }
    }

    // 6. Silky exponential damping on camera rig
    if (autoRotateRef.current && rig.mode === "none" && viewMode === "3d") {
      rig.goalYaw += dt * 0.14;
    }

    const damp = 1 - Math.exp(-10 * dt);
    rig.yaw += (rig.goalYaw - rig.yaw) * damp;
    rig.pitch += (rig.goalPitch - rig.pitch) * damp;
    rig.distance += (rig.goalDistance - rig.distance) * damp;
    rig.targetX += (rig.goalTargetX - rig.targetX) * damp;
    rig.targetY += (rig.goalTargetY - rig.targetY) * damp;
    rig.targetZ += (rig.goalTargetZ - rig.targetZ) * damp;

    const aspect = Math.max(size.width / Math.max(size.height, 1), 0.1);
    if (viewMode === "2d" && orthoCamRef.current) {
      const halfH = rig.distance * Math.tan(THREE.MathUtils.degToRad(25));
      const halfW = halfH * aspect;
      const cam = orthoCamRef.current;
      cam.left = -halfW;
      cam.right = halfW;
      cam.top = halfH;
      cam.bottom = -halfH;
      cam.position.set(rig.targetX, rig.targetY, 140);
      cam.lookAt(rig.targetX, rig.targetY, 0);
      cam.updateProjectionMatrix();
    } else if (perspCamRef.current) {
      const cam = perspCamRef.current;
      const cosPitch = Math.cos(rig.pitch);
      cam.position.set(
        rig.targetX + Math.sin(rig.yaw) * cosPitch * rig.distance,
        rig.targetY + Math.sin(rig.pitch) * rig.distance,
        rig.targetZ + Math.cos(rig.yaw) * cosPitch * rig.distance
      );
      cam.lookAt(rig.targetX, rig.targetY, rig.targetZ);
    }

    // 6. Render via TSL RenderPipeline + bloom()
    const cam = activeCameraRef.current;
    if (pipelineRef.current) {
      try {
        pipelineRef.current.render();
      } catch (err) {
        console.error("RenderPipeline.render() failed, falling back:", err);
        pipelineRef.current = null;
        if (cam) gl.render(scene, cam);
      }
    } else if (cam) {
      gl.render(scene, cam);
    }

    // 7. Project screen-space labels for root + top direct dependencies (~15Hz)
    labelAccRef.current += delta;
    if (labelAccRef.current >= 0.065 && cam && graphBuffers.nodeCount > 0) {
      labelAccRef.current = 0;
      const { nodeCount, positions3D, depths } = graphBuffers;
      const zScale = 1 - morphProgressRef.current;
      const v = projVecRef.current;
      const projected: ProjectedLabel[] = [];

      for (let i = 0; i < nodeCount && projected.length < 9; i++) {
        const d = depths[i];
        if (d > 1) continue;
        const i3 = i * 3;
        v.set(
          positions3D[i3],
          positions3D[i3 + 1],
          positions3D[i3 + 2] * zScale
        );
        v.project(cam);
        if (v.z < -1 || v.z > 1) continue;
        const sx = (v.x * 0.5 + 0.5) * size.width;
        const sy = (-v.y * 0.5 + 0.5) * size.height;
        if (sx < 60 || sx > size.width - 60 || sy < 95 || sy > size.height - 45) {
          continue;
        }
        // De-overlap screen-space labels so node names never stack on top of each other
        const collides = projected.some(
          (p) => Math.abs(p.x - sx) < 112 && Math.abs(p.y - sy) < 24
        );
        if (collides && d > 0) continue;
        projected.push({ index: i, x: sx, y: sy, isRoot: d === 0 });
      }
      onLabelsRef.current(projected);
    }

    // 8. Rolling FPS telemetry (throttled to 2Hz)
    fpsAccRef.current.frames += 1;
    fpsAccRef.current.elapsed += delta;
    if (fpsAccRef.current.elapsed >= 0.5) {
      const measured = Math.round(
        fpsAccRef.current.frames / fpsAccRef.current.elapsed
      );
      setFps(measured);
      fpsAccRef.current.frames = 0;
      fpsAccRef.current.elapsed = 0;
    }
  }, 1);

  return (
    <group ref={rootGroupRef}>
      {/* TSL procedural deep-sapphire / cyan-horizon holographic backdrop dome */}
      <mesh material={backdropMaterial} frustumCulled={false}>
        <sphereGeometry args={[320, 32, 24]} />
      </mesh>

      {/* Ambient spatial telemetry particles */}
      <points geometry={dustGeometry} frustumCulled={false}>
        <pointsMaterial
          color={theme === "light" ? "#1e40af" : "#38bdf8"}
          size={0.55}
          transparent
          opacity={theme === "light" ? 0.42 : 0.32}
          sizeAttenuation
          depthWrite={false}
        />
      </points>

      {/* JARVIS holographic concentric sphere shells & equatorial telemetry rings */}
      <mesh>
        <icosahedronGeometry args={[22.4, 2]} />
        <meshBasicMaterial
          color={theme === "light" ? "#1d4ed8" : "#0ea5e9"}
          wireframe
          transparent
          opacity={theme === "light" ? 0.24 : 0.055}
          depthWrite={false}
        />
      </mesh>
      <mesh>
        <icosahedronGeometry args={[7.6, 2]} />
        <meshBasicMaterial
          color={theme === "light" ? "#0369a1" : "#38bdf8"}
          wireframe
          transparent
          opacity={theme === "light" ? 0.28 : 0.075}
          depthWrite={false}
        />
      </mesh>
      <mesh rotation={[-Math.PI / 2, 0, 0]}>
        <ringGeometry args={[7.5, 7.64, 96]} />
        <meshBasicMaterial
          color={theme === "light" ? "#0284c7" : "#22d3ee"}
          transparent
          opacity={theme === "light" ? 0.52 : 0.22}
          side={THREE.DoubleSide}
          depthWrite={false}
        />
      </mesh>
      <mesh rotation={[-Math.PI / 2, 0, 0]}>
        <ringGeometry args={[13.6, 13.74, 128]} />
        <meshBasicMaterial
          color={theme === "light" ? "#1d4ed8" : "#38bdf8"}
          transparent
          opacity={theme === "light" ? 0.36 : 0.14}
          side={THREE.DoubleSide}
          depthWrite={false}
        />
      </mesh>
      <mesh rotation={[-Math.PI / 2, 0, 0]}>
        <ringGeometry args={[22.1, 22.28, 128]} />
        <meshBasicMaterial
          color={theme === "light" ? "#4338ca" : "#6366f1"}
          transparent
          opacity={theme === "light" ? 0.28 : 0.11}
          side={THREE.DoubleSide}
          depthWrite={false}
        />
      </mesh>
    </group>
  );
}
