/**
 * Non-reactive mutable typed-array buffer store for graph geometry and selection highlighting.
 *
 * Kept strictly outside React / Zustand state so high-frequency `useFrame`
 * rendering, camera damping, and 3D <-> 2D Z-axis morphing never trigger React re-renders.
 */
export interface GraphBufferData {
  revision: number;
  highlightRevision: number;
  nodeCount: number;
  edgeCount: number;
  /** Packed 3D node positions: `[x0, y0, z0, x1, y1, z1, ...]` */
  positions3D: Float32Array;
  /** Node sphere radii */
  radii: Float32Array;
  /** Dependency shell depth per node */
  depths: Float32Array;
  /** Packed 24-bit RGB hex colors per node */
  colors: Uint32Array;
  /** Leiden community ID per node */
  clusterIds: Uint32Array;
  /** Bit flags (bit 0 = is_super_node, bits 1..3 = usage_status) */
  flags: Uint32Array;
  /** Packed edge index pairs: `[src0, dst0, src1, dst1, ...]` */
  edges: Uint32Array;

  /** Selection / isolation highlight sets */
  selectedIndex: number | null;
  hoveredIndex: number | null;
  ancestorSet: Set<number>;
  downstreamSet: Set<number>;

  /** Imperative camera commands consumed by GraphScene */
  flyToNodeIndex: number | null;
  flyToSeq: number;
  resetCameraSeq: number;
}

export const graphBuffers: GraphBufferData = {
  revision: 0,
  highlightRevision: 0,
  nodeCount: 0,
  edgeCount: 0,
  positions3D: new Float32Array(0),
  radii: new Float32Array(0),
  depths: new Float32Array(0),
  colors: new Uint32Array(0),
  clusterIds: new Uint32Array(0),
  flags: new Uint32Array(0),
  edges: new Uint32Array(0),

  selectedIndex: null,
  hoveredIndex: null,
  ancestorSet: new Set<number>(),
  downstreamSet: new Set<number>(),

  flyToNodeIndex: null,
  flyToSeq: 0,
  resetCameraSeq: 0,
};

export function setGraphHover(hoveredIndex: number | null): void {
  if (graphBuffers.hoveredIndex !== hoveredIndex) {
    graphBuffers.hoveredIndex = hoveredIndex;
    graphBuffers.highlightRevision += 1;
  }
}

export function setGraphHighlight(
  selectedIndex: number | null,
  ancestors: number[] = [],
  downstream: number[] = []
): void {
  graphBuffers.selectedIndex = selectedIndex;
  graphBuffers.ancestorSet = new Set(ancestors);
  graphBuffers.downstreamSet = new Set(downstream);
  graphBuffers.highlightRevision += 1;
}

export function requestFlyToNode(index: number): void {
  graphBuffers.flyToNodeIndex = index;
  graphBuffers.flyToSeq += 1;
}

export function requestResetCamera(): void {
  graphBuffers.resetCameraSeq += 1;
}
