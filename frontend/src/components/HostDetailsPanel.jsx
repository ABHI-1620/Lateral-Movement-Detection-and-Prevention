import React, { useState, useEffect } from 'react';
import { Server, Activity } from 'lucide-react';

const HostDetailsPanel = ({ agentId }) => {
    const [hostDetails, setHostDetails] = useState(null);
    const [loading, setLoading] = useState(true);

    useEffect(() => {
        fetchHostDetails();
        const interval = setInterval(fetchHostDetails, 5000); // Refresh every 5s for real-time updates
        return () => clearInterval(interval);
    }, [agentId]);

    const fetchHostDetails = async () => {
        if (!agentId) {
            setLoading(false);
            return;
        }

        try {
            const response = await fetch(`http://localhost:8001/api/v1/hosts/${agentId}`);
            const data = await response.json();
            setHostDetails(data);
            setLoading(false);
        } catch (error) {
            console.error('Error fetching host details:', error);
            setLoading(false);
        }
    };

    if (loading) {
        return (
            <div className="bg-slate-900/50 rounded-xl p-4 border border-slate-800">
                <h2 className="text-xl font-bold text-white mb-4 flex items-center gap-2">
                    <Server className="w-5 h-5" />
                    Host Details
                </h2>
                <p className="text-slate-400 text-center py-8">Loading...</p>
            </div>
        );
    }

    if (!agentId || !hostDetails) {
        return (
            <div className="bg-slate-900/50 rounded-xl p-4 border border-slate-800">
                <h2 className="text-xl font-bold text-white mb-4 flex items-center gap-2">
                    <Server className="w-5 h-5" />
                    Host Details
                </h2>
                <p className="text-slate-400 text-center py-8">No host data</p>
            </div>
        );
    }

    const isOnline = hostDetails.status === 'online';

    return (
        <div className="bg-slate-900/50 rounded-xl p-4 border border-slate-800">
            <h2 className="text-xl font-bold text-white mb-4 flex items-center gap-2">
                <Server className="w-5 h-5" />
                Host Details
            </h2>

            <div className="space-y-3">
                {/* Status */}
                <div className="flex items-center gap-2">
                    <Activity className={`w-4 h-4 ${hostDetails.status === 'online' ? 'text-green-500' : 'text-red-500'}`} />
                    <span className={`text-sm font-semibold ${hostDetails.status === 'online' ? 'text-green-400' : 'text-red-400'}`}>
                        {hostDetails.status === 'online' ? 'Online' : 'Offline'}
                    </span>
                </div>

                {/* Hostname */}
                <div>
                    <div className="text-xs text-slate-500 mb-1">Hostname</div>
                    <div className="text-sm text-white font-medium">{hostDetails.hostname || 'Unknown'}</div>
                </div>

                {/* IP Address */}
                <div>
                    <div className="text-xs text-slate-500 mb-1">IP Address</div>
                    <div className="text-sm text-white font-medium">{hostDetails.ip_address || 'Unknown'}</div>
                </div>

                {/* OS Version */}
                <div>
                    <div className="text-xs text-slate-500 mb-1">OS Version</div>
                    <div className="text-sm text-white font-medium">{hostDetails.os_version || 'Unknown'}</div>
                </div>

                {/* Agent Version */}
                <div>
                    <div className="text-xs text-slate-500 mb-1">Agent Version</div>
                    <div className="text-sm text-white font-medium">{hostDetails.agent_version || 'Unknown'}</div>
                </div>

                {/* Last Seen */}
                {hostDetails.last_seen && (
                    <div>
                        <div className="text-xs text-slate-500 mb-1">Last Seen</div>
                        <div className="text-sm text-slate-300">
                            {new Date(hostDetails.last_seen).toLocaleString()}
                        </div>
                    </div>
                )}
            </div>
        </div>
    );
};

export default HostDetailsPanel;
