import { useEffect, useRef, useState } from 'react';
import { Network } from 'vis-network';
import { DataSet } from 'vis-data';
import HostDetailsPanel from './HostDetailsPanel';
import { X, RefreshCw } from 'lucide-react';

// ── Node colour by hostname keyword ──────────────────────────────────────────
const getNodeColor = (nodeId = '') => {
    const id = nodeId.toLowerCase();

    // Unknown external source placeholder
    if (id === 'external') {
        return {
            background: '#7c3aed', border: '#4c1d95',
            highlight: { background: '#a78bfa', border: '#7c3aed' },
            hover:     { background: '#a78bfa', border: '#7c3aed' },
        };
    }
    // Domain Controller
    if (id.includes('dc') || id.includes('domain-controller') || id.includes('pdc') || id.includes('bdc')) {
        return {
            background: '#dc2626', border: '#7f1d1d',
            highlight: { background: '#ef4444', border: '#991b1b' },
            hover:     { background: '#ef4444', border: '#991b1b' },
        };
    }
    // Server
    if (id.includes('srv') || id.includes('server') || id.includes('fs') || id.includes('db') || id.includes('web')) {
        return {
            background: '#b45309', border: '#451a03',
            highlight: { background: '#f59e0b', border: '#78350f' },
            hover:     { background: '#f59e0b', border: '#78350f' },
        };
    }
    // Raw IP address (known source, not a registered agent)
    if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(nodeId)) {
        return {
            background: '#0f766e', border: '#134e4a',
            highlight: { background: '#2dd4bf', border: '#0f766e' },
            hover:     { background: '#2dd4bf', border: '#0f766e' },
        };
    }
    // Default — workstation / unknown host
    return {
        background: '#1d4ed8', border: '#1e3a8a',
        highlight: { background: '#60a5fa', border: '#1d4ed8' },
        hover:     { background: '#60a5fa', border: '#1d4ed8' },
    };
};

// ── Vis.js global options ─────────────────────────────────────────────────────
const VIS_OPTIONS = {
    autoResize: false,          // we handle resize manually via ResizeObserver
    width:  '100%',
    height: '100%',
    physics: {
        enabled: true,
        stabilization: {
            enabled: true,
            iterations: 150,
            updateInterval: 25,
            fit: true,
        },
        barnesHut: {
            gravitationalConstant: -8000,
            centralGravity: 0.3,
            springLength: 180,
            springConstant: 0.04,
            damping: 0.12,
            avoidOverlap: 0.8,
        },
    },
    layout: {
        improvedLayout: true,
        hierarchical: false,
    },
    interaction: {
        hover: true,
        tooltipDelay: 150,
        zoomView: true,
        dragView: true,
        dragNodes: true,
        navigationButtons: false,
        keyboard: { enabled: false },
    },
    nodes: {
        shape: 'box',
        margin: { top: 10, right: 14, bottom: 10, left: 14 },
        borderWidth: 2,
        borderWidthSelected: 3,
        shadow: { enabled: true, color: 'rgba(0,0,0,0.4)', size: 8, x: 2, y: 3 },
        widthConstraint: { minimum: 120, maximum: 240 },
        font: {
            color: '#f1f5f9',
            size: 12,
            face: 'ui-monospace, "Cascadia Code", Consolas, monospace',
            // NO multi:'html' — plain \n line-breaks work out of the box
            multi: false,
        },
    },
    edges: {
        width: 2,
        color: { color: '#475569', highlight: '#94a3b8', hover: '#94a3b8' },
        arrows: { to: { enabled: true, scaleFactor: 0.7, type: 'arrow' } },
        smooth: { type: 'curvedCW', roundness: 0.2 },
        font: {
            color: '#cbd5e1',
            size: 11,
            align: 'middle',
            background: '#0f172a',
            strokeWidth: 0,
        },
        selectionWidth: 3,
    },
};

// ── Component ─────────────────────────────────────────────────────────────────
const AttackGraph = ({ updateTrigger, onNodeSelect }) => {
    const containerRef  = useRef(null);
    const networkRef    = useRef(null);
    const nodesDS       = useRef(null);
    const edgesDS       = useRef(null);
    const isCreating    = useRef(false);  // guards against race-condition double-init
    const lastHashRef   = useRef('');

    const [error,   setError]   = useState(null);
    const [isEmpty, setIsEmpty] = useState(false);
    const [loading, setLoading] = useState(true);
    const [selectedAgentId, setSelectedAgentId] = useState(null);

    // ── Initial fetch + polling ───────────────────────────────────────────────
    useEffect(() => {
        fetchGraph();
    }, [updateTrigger]);

    // ── ResizeObserver — keeps canvas in sync with container ──────────────────
    useEffect(() => {
        if (!containerRef.current) return;
        const ro = new ResizeObserver(() => {
            if (!networkRef.current || !containerRef.current) return;
            const { offsetWidth: w, offsetHeight: h } = containerRef.current;
            networkRef.current.setSize(`${w}px`, `${h}px`);
            networkRef.current.redraw();
        });
        ro.observe(containerRef.current);
        return () => ro.disconnect();
    }, []);

    // ── Cleanup on unmount ────────────────────────────────────────────────────
    useEffect(() => {
        return () => {
            if (networkRef.current) {
                networkRef.current.destroy();
                networkRef.current = null;
            }
        };
    }, []);

    // ── Format raw node for vis.js ────────────────────────────────────────────
    const formatNode = (n) => ({
        id:       n.id,
        label:    n.label,          // backend sends "hostname\nIP" — \n renders as newline
        color:    getNodeColor(n.id),
        font:     { color: '#f1f5f9', size: 12 },
        agent_id: n.agent_id || null,  // UUID for reliable host lookup
    });

    // ── Format raw edge for vis.js ────────────────────────────────────────────
    const formatEdge = (e) => ({
        id:    `${e.from}→${e.to}|${e.label}`,
        from:  e.from,
        to:    e.to,
        label: e.label,
    });

    // ── Main fetch + render ───────────────────────────────────────────────────
    const fetchGraph = async () => {
        try {
            setError(null);
            const res = await fetch('http://localhost:8001/api/v1/graph?minutes=60');
            if (!res.ok) throw new Error(`Backend returned ${res.status}`);
            const data = await res.json();

            // Skip if nothing changed
            const hash = `${data.nodes?.length ?? 0}:${data.edges?.length ?? 0}`;
            if (hash === lastHashRef.current && networkRef.current) {
                setLoading(false);
                return;
            }
            lastHashRef.current = hash;

            if (!data.nodes || data.nodes.length === 0) {
                setIsEmpty(true);
                setLoading(false);
                if (networkRef.current) {
                    networkRef.current.destroy();
                    networkRef.current = null;
                    nodesDS.current = null;
                    edgesDS.current = null;
                }
                return;
            }

            setIsEmpty(false);
            const fmtNodes = data.nodes.map(formatNode);
            const fmtEdges = data.edges.map(formatEdge);

            if (!networkRef.current && !isCreating.current) {
                // ── First render: create the network ─────────────────────────
                isCreating.current = true;
                nodesDS.current = new DataSet(fmtNodes);
                edgesDS.current = new DataSet(fmtEdges);

                networkRef.current = new Network(
                    containerRef.current,
                    { nodes: nodesDS.current, edges: edgesDS.current },
                    VIS_OPTIONS,
                );

                networkRef.current.on('stabilizationIterationsDone', () => {
                    networkRef.current.setOptions({ physics: { enabled: false } });
                    networkRef.current.fit({
                        animation: { duration: 600, easingFunction: 'easeInOutQuad' },
                    });
                    setLoading(false);
                });

                // Fallback: if stabilization never fires, show after 3 s
                setTimeout(() => setLoading(false), 3000);

                networkRef.current.on('selectNode', ({ nodes }) => {
                    if (nodes.length > 0) {
                        const nodeId = nodes[0];
                        const nodeData = nodesDS.current ? nodesDS.current.get(nodeId) : null;
                        const lookupId = (nodeData && nodeData.agent_id) ? nodeData.agent_id : nodeId;
                        setSelectedAgentId(lookupId);
                        if (onNodeSelect) onNodeSelect(lookupId);
                    }
                });
                networkRef.current.on('deselectNode', () => {
                    setSelectedAgentId(null);
                    if (onNodeSelect) onNodeSelect(null);
                });

                isCreating.current = false;

            } else if (networkRef.current && nodesDS.current && edgesDS.current) {
                // ── Delta update: only add/remove/change what changed ─────────
                const curNodeIds  = new Set(nodesDS.current.getIds());
                const nextNodeIds = new Set(fmtNodes.map(n => n.id));
                const curEdgeIds  = new Set(edgesDS.current.getIds());
                const nextEdgeIds = new Set(fmtEdges.map(e => e.id));

                nodesDS.current.update(fmtNodes);
                nodesDS.current.remove([...curNodeIds].filter(id => !nextNodeIds.has(id)));
                edgesDS.current.update(fmtEdges);
                edgesDS.current.remove([...curEdgeIds].filter(id => !nextEdgeIds.has(id)));

                const nodesChanged = curNodeIds.size !== nextNodeIds.size;
                const edgesChanged = curEdgeIds.size !== nextEdgeIds.size;
                if (nodesChanged || edgesChanged) {
                    // Re-enable physics briefly to reflow, then freeze
                    networkRef.current.setOptions({ physics: { enabled: true } });
                    setTimeout(() => {
                        if (networkRef.current) {
                            networkRef.current.setOptions({ physics: { enabled: false } });
                            networkRef.current.fit({
                                animation: { duration: 600, easingFunction: 'easeInOutQuad' },
                            });
                        }
                    }, 1500);
                }
                setLoading(false);
            }
        } catch (e) {
            console.error('Graph fetch error:', e);
            setError(e.message);
            setLoading(false);
        }
    };

    return (
        <div className="w-full h-full relative overflow-hidden bg-slate-950 rounded-b-xl">

            {/* Subtle grid background */}
            <div
                className="absolute inset-0 pointer-events-none opacity-20"
                style={{
                    backgroundImage:
                        'radial-gradient(circle, #334155 1px, transparent 1px)',
                    backgroundSize: '28px 28px',
                }}
            />

            {/* Vis.js canvas mount point */}
            <div ref={containerRef} className="absolute inset-0" />

            {/* Loading spinner */}
            {loading && !error && !isEmpty && (
                <div className="absolute inset-0 flex flex-col items-center justify-center z-10 pointer-events-none">
                    <RefreshCw size={22} className="text-blue-400 animate-spin mb-2" />
                    <span className="text-slate-400 text-xs">Building graph…</span>
                </div>
            )}

            {/* Empty state */}
            {isEmpty && !error && (
                <div className="absolute inset-0 flex flex-col items-center justify-center z-10 pointer-events-none">
                    <div className="text-slate-500 text-base font-medium mb-1">No lateral movement detected</div>
                    <div className="text-slate-600 text-sm">Perform SSH / RDP connections to see nodes appear</div>
                </div>
            )}

            {/* Error state */}
            {error && (
                <div className="absolute inset-0 flex items-center justify-center z-10">
                    <div className="bg-red-950/80 border border-red-700 rounded-xl px-5 py-4 max-w-sm text-center">
                        <p className="text-red-400 text-sm font-semibold mb-1">Graph failed to load</p>
                        <p className="text-slate-400 text-xs">{error}</p>
                        <button
                            onClick={fetchGraph}
                            className="mt-3 px-3 py-1.5 bg-red-900/50 hover:bg-red-800 text-red-300 text-xs rounded-lg border border-red-700 transition"
                        >
                            Retry
                        </button>
                    </div>
                </div>
            )}

            {/* Legend */}
            {!isEmpty && !error && (
                <div className="absolute bottom-3 left-3 z-10 flex items-center gap-3 bg-slate-900/80 backdrop-blur-sm border border-slate-700/50 rounded-lg px-3 py-1.5 pointer-events-none flex-wrap">
                    {[
                        { color: '#dc2626', label: 'Domain Controller' },
                        { color: '#b45309', label: 'Server' },
                        { color: '#1d4ed8', label: 'Host' },
                        { color: '#0f766e', label: 'Raw IP' },
                        { color: '#7c3aed', label: 'External' },
                    ].map(({ color, label }) => (
                        <div key={label} className="flex items-center gap-1.5">
                            <div className="w-3 h-3 rounded-sm border border-white/20" style={{ backgroundColor: color }} />
                            <span className="text-[10px] text-slate-400">{label}</span>
                        </div>
                    ))}
                </div>
            )}

            {/* Standalone slide-out panel (only when used without onNodeSelect prop) */}
            {!onNodeSelect && (
                <div className={`
                    absolute top-0 right-0 h-full w-80 bg-slate-950/95 shadow-2xl backdrop-blur-md
                    border-l border-slate-700/50 transition-transform duration-300 ease-in-out
                    ${selectedAgentId ? 'translate-x-0' : 'translate-x-full'}
                    z-50 flex flex-col
                `}>
                    <div className="p-3 border-b border-slate-800 flex justify-between items-center bg-slate-900">
                        <h3 className="text-white text-sm font-semibold">Node Details</h3>
                        <button
                            onClick={() => setSelectedAgentId(null)}
                            className="text-slate-400 hover:text-white transition bg-slate-800 p-1 rounded hover:bg-slate-700"
                        >
                            <X size={14} />
                        </button>
                    </div>
                    <div className="flex-1 overflow-y-auto p-4">
                        {selectedAgentId
                            ? <HostDetailsPanel agentId={selectedAgentId} />
                            : <p className="text-slate-500 text-sm text-center mt-8">No node selected</p>
                        }
                    </div>
                </div>
            )}
        </div>
    );
};

export default AttackGraph;
