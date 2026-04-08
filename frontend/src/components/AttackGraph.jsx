import React, { useEffect, useRef } from 'react';
import { Network } from 'vis-network';

const AttackGraph = ({ updateTrigger }) => {
    const containerRef = useRef(null);
    const networkRef = useRef(null);

    useEffect(() => {
        fetchGraph();
    }, [updateTrigger]);

    const fetchGraph = async () => {
        try {
            // In a real app, use axios. Imported locally or passed as prop?
            // Assuming axios is globally available or we use fetch
            const response = await fetch("http://localhost:8001/api/v1/graph?minutes=60");
            const data = await response.json();

            if (containerRef.current && data) {
                const nodes = data.nodes.map(n => ({
                    ...n,
                    shape: 'box',
                    size: 30,
                    color: n.label.includes('DC') ? '#ef4444' : (n.label.includes('SRV') ? '#f59e0b' : '#3b82f6'),
                    font: {
                        color: '#ffffff',
                        size: 14,
                        multi: 'html',
                        bold: { color: '#ffffff' }
                    },
                    margin: 10,
                    widthConstraint: { minimum: 120, maximum: 200 }
                }));

                const edges = data.edges.map(e => ({
                    ...e,
                    color: { color: '#94a3b8' },
                    font: { color: '#cbd5e1', align: 'top' }
                }));

                const options = {
                    physics: {
                        stabilization: false,
                        barnesHut: {
                            springConstant: 0,
                            avoidOverlap: 0.2
                        }
                    },
                    layout: {
                        randomSeed: 2
                    }
                };

                if (!networkRef.current) {
                    networkRef.current = new Network(containerRef.current, { nodes, edges }, options);
                } else {
                    networkRef.current.setData({ nodes, edges });
                }
            }
        } catch (e) {
            console.error("Graph fetch error", e);
        }
    };

    return (
        <div className="w-full h-full relative">
            <div ref={containerRef} className="w-full h-full" />
        </div>
    );
};

export default AttackGraph;
