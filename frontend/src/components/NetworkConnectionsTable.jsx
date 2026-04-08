import React, { useState, useEffect } from 'react';
import { Network, RefreshCw, ChevronLeft, ChevronRight } from 'lucide-react';

const PAGE_SIZE = 10;

const STATUS_STYLES = {
    ESTABLISHED:  'bg-green-900/40 text-green-300 border-green-700',
    SYN_SENT:     'bg-yellow-900/40 text-yellow-300 border-yellow-700',
    SYN_RECV:     'bg-yellow-900/40 text-yellow-300 border-yellow-700',
    TIME_WAIT:    'bg-slate-700/60 text-slate-400 border-slate-600',
    CLOSE_WAIT:   'bg-orange-900/40 text-orange-300 border-orange-700',
    FIN_WAIT:     'bg-orange-900/40 text-orange-300 border-orange-700',
    LAST_ACK:     'bg-red-900/40 text-red-300 border-red-700',
    UNKNOWN:      'bg-slate-700/60 text-slate-500 border-slate-600',
};

const statusStyle = (status) => STATUS_STYLES[status] || STATUS_STYLES.UNKNOWN;

const NetworkConnectionsTable = () => {
    const [connections, setConnections] = useState([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState(null);
    const [lastUpdated, setLastUpdated] = useState(null);
    const [page, setPage] = useState(0);

    const totalPages = Math.ceil(connections.length / PAGE_SIZE);
    const paged = connections.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);

    useEffect(() => {
        fetchConnections();
        const interval = setInterval(fetchConnections, 5000);
        return () => clearInterval(interval);
    }, []);

    // Reset to page 0 when data changes (e.g. new agent connects)
    useEffect(() => {
        setPage(0);
    }, [connections.length]);

    const fetchConnections = async () => {
        try {
            const response = await fetch('http://localhost:8001/api/v1/connections?limit=200');
            if (!response.ok) throw new Error(`HTTP ${response.status}`);
            const data = await response.json();
            setConnections(data.connections || []);
            setLastUpdated(new Date());
            setError(null);
        } catch (err) {
            console.error('Error fetching connections:', err);
            setError(err.message);
        } finally {
            setLoading(false);
        }
    };

    const truncate = (str, maxLen = 20) => {
        if (!str || str === 'N/A') return <span className="text-slate-600">N/A</span>;
        return str.length > maxLen ? str.substring(0, maxLen) + '…' : str;
    };

    return (
        <div className="bg-slate-900/50 rounded-xl p-4 border border-slate-800">
            {/* Header */}
            <div className="flex items-center justify-between mb-4">
                <h2 className="text-xl font-bold text-white flex items-center gap-2">
                    <Network className="w-5 h-5 text-blue-400" />
                    Network Connections
                </h2>
                <button
                    onClick={fetchConnections}
                    className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-700 transition"
                    title="Refresh"
                >
                    <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
                </button>
            </div>

            {/* Body */}
            {loading ? (
                <p className="text-slate-400 text-center py-8">Loading connections...</p>
            ) : error ? (
                <div className="text-center py-8">
                    <p className="text-red-400 text-sm">Failed to load: {error}</p>
                    <p className="text-slate-500 text-xs mt-1">Is the backend running on port 8001?</p>
                </div>
            ) : connections.length === 0 ? (
                <div className="text-center py-8">
                    <p className="text-slate-400">No active connections</p>
                    <p className="text-slate-600 text-xs mt-1">
                        Waiting for agent telemetry — connections appear once an agent checks in.
                    </p>
                </div>
            ) : (
                <>
                    <div className="overflow-x-auto">
                        <table className="w-full text-xs">
                            <thead>
                                <tr className="text-left border-b border-slate-700">
                                    <th className="pb-2 pr-3 text-slate-400 font-medium whitespace-nowrap">Local</th>
                                    <th className="pb-2 pr-3 text-slate-400 font-medium whitespace-nowrap">Remote</th>
                                    <th className="pb-2 pr-3 text-slate-400 font-medium">Proto</th>
                                    <th className="pb-2 pr-3 text-slate-400 font-medium">Status</th>
                                    <th className="pb-2 pr-3 text-slate-400 font-medium">Process</th>
                                    <th className="pb-2 text-slate-400 font-medium">User</th>
                                </tr>
                            </thead>
                            <tbody>
                                {paged.map((conn, idx) => (
                                    <tr key={page * PAGE_SIZE + idx} className="border-b border-slate-800/50 hover:bg-slate-800/30">
                                        <td className="py-1.5 pr-3 text-slate-300 font-mono whitespace-nowrap">
                                            {conn.local_ip}:{conn.local_port}
                                        </td>
                                        <td className="py-1.5 pr-3 text-slate-300 font-mono whitespace-nowrap">
                                            {conn.remote_ip !== 'N/A'
                                                ? <>{conn.remote_ip}:{conn.remote_port}</>
                                                : <span className="text-slate-600">—</span>}
                                        </td>
                                        <td className="py-1.5 pr-3">
                                            <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold border ${
                                                conn.protocol === 'TCP'
                                                    ? 'bg-blue-600/20 text-blue-400 border-blue-600/30'
                                                    : 'bg-purple-600/20 text-purple-400 border-purple-600/30'
                                            }`}>
                                                {conn.protocol}
                                            </span>
                                        </td>
                                        <td className="py-1.5 pr-3">
                                            <span className={`px-1.5 py-0.5 rounded text-[10px] font-mono border ${statusStyle(conn.status)}`}>
                                                {conn.status}
                                            </span>
                                        </td>
                                        <td className="py-1.5 pr-3 text-slate-300 font-mono">
                                            {truncate(conn.process?.name)}
                                        </td>
                                        <td className="py-1.5 text-slate-400">
                                            {truncate(conn.process?.username)}
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>

                    {/* Pagination */}
                    {totalPages > 1 && (
                        <div className="flex items-center justify-between mt-3 pt-3 border-t border-slate-700/50">
                            <button
                                onClick={() => setPage(p => Math.max(0, p - 1))}
                                disabled={page === 0}
                                className="flex items-center gap-1 px-2 py-1 rounded text-xs text-slate-400 hover:text-white hover:bg-slate-700 disabled:opacity-30 disabled:cursor-not-allowed transition"
                            >
                                <ChevronLeft className="w-3.5 h-3.5" /> Prev
                            </button>
                            <span className="text-xs text-slate-500">
                                Page {page + 1} of {totalPages}
                                <span className="ml-2 text-slate-600">({connections.length} total)</span>
                            </span>
                            <button
                                onClick={() => setPage(p => Math.min(totalPages - 1, p + 1))}
                                disabled={page >= totalPages - 1}
                                className="flex items-center gap-1 px-2 py-1 rounded text-xs text-slate-400 hover:text-white hover:bg-slate-700 disabled:opacity-30 disabled:cursor-not-allowed transition"
                            >
                                Next <ChevronRight className="w-3.5 h-3.5" />
                            </button>
                        </div>
                    )}
                </>
            )}

            {/* Footer */}
            <div className="mt-2 flex items-center justify-between text-[10px] text-slate-600">
                <span>
                    {connections.length > 0 && `${connections.length} connection${connections.length !== 1 ? 's' : ''}`}
                </span>
                {lastUpdated && <span>Updated {lastUpdated.toLocaleTimeString()}</span>}
            </div>
        </div>
    );
};

export default NetworkConnectionsTable;
