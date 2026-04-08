import React, { useState, useEffect } from 'react';

const NetworkConnectionsTable = () => {
    const [connections, setConnections] = useState([]);

    useEffect(() => {
        fetchConnections();
        const interval = setInterval(fetchConnections, 5000); // Real-time: refresh every 5s
        return () => clearInterval(interval);
    }, []);

    const fetchConnections = async () => {
        try {
            const response = await fetch('http://localhost:8001/api/v1/connections?limit=20');
            const data = await response.json();
            setConnections(data.connections || []);
        } catch (error) {
            console.error('Error fetching connections:', error);
        }
    };

    const truncate = (str, maxLen = 30) => {
        if (!str) return 'N/A';
        return str.length > maxLen ? str.substring(0, maxLen) + '...' : str;
    };

    return (
        <div className="bg-slate-900/50 rounded-xl p-4 border border-slate-800">
            <h2 className="text-xl font-bold text-white mb-4">🌐 Network Connections</h2>

            {connections.length === 0 ? (
                <p className="text-slate-400 text-center py-8">No active connections</p>
            ) : (
                <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                        <thead>
                            <tr className="text-left border-b border-slate-700">
                                <th className="pb-2 text-slate-400 font-medium">Local</th>
                                <th className="pb-2 text-slate-400 font-medium">Remote</th>
                                <th className="pb-2 text-slate-400 font-medium">Protocol</th>
                                <th className="pb-2 text-slate-400 font-medium">Process</th>
                                <th className="pb-2 text-slate-400 font-medium">User</th>
                            </tr>
                        </thead>
                        <tbody>
                            {connections.map((conn, idx) => (
                                <tr key={idx} className="border-b border-slate-800/50 hover:bg-slate-800/30">
                                    <td className="py-2 text-slate-300">
                                        {conn.local_ip}:{conn.local_port}
                                    </td>
                                    <td className="py-2 text-slate-300">
                                        {conn.remote_ip}:{conn.remote_port}
                                    </td>
                                    <td className="py-2">
                                        <span className="px-2 py-0.5 rounded text-xs bg-blue-600/20 text-blue-400 border border-blue-600/30">
                                            {conn.protocol}
                                        </span>
                                    </td>
                                    <td className="py-2 text-slate-300 font-mono text-xs">
                                        {conn.process?.name || 'N/A'}
                                    </td>
                                    <td className="py-2 text-slate-400 text-xs">
                                        {truncate(conn.process?.username, 20)}
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}

            <div className="mt-3 text-xs text-slate-500 text-right">
                {connections.length} active connection{connections.length !== 1 ? 's' : ''}
            </div>
        </div>
    );
};

export default NetworkConnectionsTable;
