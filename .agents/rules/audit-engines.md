---
trigger: glob
pattern: "src/**/*.ts, src/**/*.tsx"
---
# JARVIS Holographic 3D/2D Visualizer

- **Renderer:** R3F with Three.js `WebGPURenderer` (r187+).
- **Performance:** Nodes MUST use `@three.ez/instanced-mesh` (`InstancedMesh2`) for dynamic BVH raycasting and 1-draw-call performance. Do not mount `<mesh>` per dependency.
- **Materials:** Use TSL (Three.js Shading Language) `RenderPipeline` for bloom and glowing rim shaders.
- **State:** Decouple React state from `useFrame`. Update `Float32Array` buffers directly for layout coordinates from Rust.
- **View Morph:** 3D `PerspectiveCamera` smoothly interpolates Z-coordinates to 0 and transitions to an `OrthographicCamera` for 2D tactical mode.
- **HUD:** All text and audit metadata panels must be flat screen-space HTML/CSS overlays (Zustand-driven), never tilted 3D text meshes.