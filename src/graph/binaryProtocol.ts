import { Channel, invoke } from "@tauri-apps/api/core";
import type {
  AuditLens,
  DistributionProfile,
  GraphSummary,
  ProjectAuditSummary,
} from "../bindings";
import { graphBuffers, setGraphHighlight } from "./GraphBuffers";

const GRAPH_FRAME_MAGIC = 0x44414755; // "DAGU"
const HEADER_BYTES = 20;
const NODE_STRIDE_FLOATS = 8;

/**
 * Decodes a Binary Frame v2 little-endian payload streamed via `tauri::ipc::Channel`
 * directly into the mutable non-reactive `graphBuffers` store.
 */
export function decodeBinaryGraphFrame(raw: ArrayBuffer | Uint8Array): void {
  const bytes =
    raw instanceof ArrayBuffer
      ? new Uint8Array(raw)
      : new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);

  if (bytes.byteLength < HEADER_BYTES) {
    throw new Error(`Binary graph frame too small (${bytes.byteLength} bytes)`);
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magic = view.getUint32(0, true);
  if (magic !== GRAPH_FRAME_MAGIC) {
    throw new Error(`Invalid binary graph magic: 0x${magic.toString(16)}`);
  }

  const version = view.getUint32(4, true);
  if (version !== 2) {
    throw new Error(`Unsupported binary graph protocol version: ${version}`);
  }

  const nodeCount = view.getUint32(8, true);
  const edgeCount = view.getUint32(12, true);

  const nodeByteLen = nodeCount * NODE_STRIDE_FLOATS * 4;
  const edgeByteLen = edgeCount * 2 * 4;
  const expectedBytes = HEADER_BYTES + nodeByteLen + edgeByteLen;

  if (bytes.byteLength < expectedBytes) {
    throw new Error(
      `Truncated binary graph frame: got ${bytes.byteLength}, expected ${expectedBytes}`
    );
  }

  const nodeFloats = new Float32Array(
    bytes.buffer,
    bytes.byteOffset + HEADER_BYTES,
    nodeCount * NODE_STRIDE_FLOATS
  );
  const edgeIndices = new Uint32Array(
    bytes.buffer,
    bytes.byteOffset + HEADER_BYTES + nodeByteLen,
    edgeCount * 2
  );

  const positions3D = new Float32Array(nodeCount * 3);
  const radii = new Float32Array(nodeCount);
  const depths = new Float32Array(nodeCount);
  const colors = new Uint32Array(nodeCount);
  const clusterIds = new Uint32Array(nodeCount);
  const flags = new Uint32Array(nodeCount);

  for (let i = 0; i < nodeCount; i++) {
    const base = i * NODE_STRIDE_FLOATS;
    positions3D[i * 3] = nodeFloats[base];
    positions3D[i * 3 + 1] = nodeFloats[base + 1];
    positions3D[i * 3 + 2] = nodeFloats[base + 2];
    radii[i] = nodeFloats[base + 3];
    depths[i] = nodeFloats[base + 4];
    colors[i] = Math.trunc(nodeFloats[base + 5]);
    clusterIds[i] = Math.trunc(nodeFloats[base + 6]);
    flags[i] = Math.trunc(nodeFloats[base + 7]);
  }

  const edges = new Uint32Array(edgeIndices);

  graphBuffers.nodeCount = nodeCount;
  graphBuffers.edgeCount = edgeCount;
  graphBuffers.positions3D = positions3D;
  graphBuffers.radii = radii;
  graphBuffers.depths = depths;
  graphBuffers.colors = colors;
  graphBuffers.clusterIds = clusterIds;
  graphBuffers.flags = flags;
  graphBuffers.edges = edges;
  graphBuffers.revision += 1;

  // Reset highlight state on new graph load
  setGraphHighlight(null);
}

export interface StreamLoadResult {
  summary: GraphSummary;
  transferMs: number;
}

async function invokeStream(
  command: string,
  args: Record<string, unknown>
): Promise<StreamLoadResult> {
  const start = performance.now();
  const channel = new Channel<ArrayBuffer>();
  channel.onmessage = (frame) => {
    decodeBinaryGraphFrame(frame);
  };

  const summary = await invoke<GraphSummary>(command, {
    ...args,
    onFrame: channel,
  });

  const transferMs = Math.round((performance.now() - start) * 100) / 100;
  return { summary, transferMs };
}

export function loadSyntheticGraph(
  nodeCount: number,
  clustered = true
): Promise<StreamLoadResult> {
  return invokeStream("stream_synthetic_graph", { nodeCount, clustered });
}

export function loadLockfileGraph(
  path: string,
  clustered = true
): Promise<StreamLoadResult> {
  return invokeStream("parse_and_stream_lockfile", { path, clustered });
}

export function loadGithubRepo(
  repoUrl: string,
  clustered = true
): Promise<StreamLoadResult> {
  return invokeStream("stream_github_repo", { repoUrl, clustered });
}

export function runGithubDeepUsage(): Promise<StreamLoadResult> {
  return invokeStream("run_github_deep_usage", {});
}

export function toggleClusterView(
  clustered: boolean,
  expandClusterId?: number
): Promise<StreamLoadResult> {
  return invokeStream("toggle_cluster_view", {
    clustered,
    expandClusterId: expandClusterId ?? null,
  });
}

export async function runFullAuditStream(
  profile: DistributionProfile,
  offlineOnly: boolean
): Promise<{ auditSummary: ProjectAuditSummary; transferMs: number }> {
  const start = performance.now();
  const channel = new Channel<ArrayBuffer>();
  channel.onmessage = (frame) => {
    decodeBinaryGraphFrame(frame);
  };

  const auditSummary = await invoke<ProjectAuditSummary>("run_full_audit", {
    profile,
    offlineOnly,
    onFrame: channel,
  });

  const transferMs = Math.round((performance.now() - start) * 100) / 100;
  return { auditSummary, transferMs };
}

export function setAuditLensStream(
  lens: AuditLens,
  onlyRisky: boolean,
  profile: DistributionProfile
): Promise<StreamLoadResult> {
  return invokeStream("set_audit_lens", {
    lens,
    onlyRisky,
    profile,
  });
}
