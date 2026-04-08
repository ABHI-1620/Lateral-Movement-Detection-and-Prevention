import React, { useState, useEffect } from 'react';
import { Server, Activity, Monitor, HardDrive, Wifi, Clock } from 'lucide-react';

const AgentListWithDetails = ({ agents = [], loading = false }) => {
    const [selectedAgent, setSelectedAgent] = useState(null);

    useEffect(() => {
        // Auto-select first agent if none selected or if list changed
        if (agents.length > 0) {
            if (!selectedAgent) {
                setSelectedAgent(agents[0]);
            } else {
                // Update selected agent data if it's still in the list
                const updated = agents.find(a => a.id === selectedAgent.id);
                if (updated) {
                    setSelectedAgent(updated);
                }
            }
        } else {
            setSelectedAgent(null);
        }
    }, [agents, selectedAgent]);

    const getOSIcon = (osVersion) => {
        if (!osVersion) return '💻';
        if (osVersion.toLowerCase().includes('windows')) {
            return '🪟';
        } else if (osVersion.toLowerCase().includes('linux')) {
            return '🐧';
        }
        return '💻';
    };

    const formatLastSeen = (timestamp) => {
        if (!timestamp) return 'Never';
        const date = new Date(String(timestamp).endsWith('Z') ? timestamp : timestamp + 'Z');
        const now = new Date();
        const diffMs = now - date;
        const diffSecs = Math.floor(diffMs / 1000);

        if (diffSecs < 10) return 'Just now';
        if (diffSecs < 60) return `${diffSecs}s ago`;
        if (diffSecs < 3600) return `${Math.floor(diffSecs / 60)}m ago`;
        return date.toLocaleString();
    };

    if (loading) {
        return (
            <div className="bg-slate-900/50 rounded-xl p-6 border border-slate-800">
                <h2 className="text-xl font-bold text-white mb-4 flex items-center gap-2">
                    <Server className="w-5 h-5" />
                    Connected Agents
                </h2>
                <p className="text-slate-400 text-center py-8">Loading agents...</p>
            </div>
        );
    }

    return (
        <div className="bg-slate-900/50 rounded-xl p-6 border border-slate-800">
            {/* Header */}
            <div className="flex items-center justify-between mb-6">
                <h2 className="text-xl font-bold text-white flex items-center gap-2">
                    <Server className="w-5 h-5" />
                    Connected Agents
                </h2>
                <div className="flex items-center gap-2 bg-slate-800/50 px-3 py-1 rounded-full">
                    <Activity className="w-4 h-4 text-green-500" />
                    <span className="text-sm font-semibold text-green-400">{agents.length} Online</span>
                </div>
            </div>

            {agents.length === 0 ? (
                <div className="text-center py-12">
                    <Server className="w-16 h-16 text-slate-600 mx-auto mb-4" />
                    <p className="text-slate-400 text-lg mb-2">No agents connected</p>
                    <p className="text-slate-500 text-sm">Start your Windows and Linux agents to begin monitoring</p>
                </div>
            ) : (
                <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                    {/* Agent List */}
                    <div className="lg:col-span-1 space-y-3">
                        {agents.map((agent) => (
                            <div
                                key={agent.id}
                                onClick={() => setSelectedAgent(agent)}
                                className={`
                                    p-4 rounded-lg border-2 cursor-pointer transition-all duration-200
                                    ${selectedAgent?.id === agent.id
                                        ? 'bg-blue-900/30 border-blue-500 shadow-lg shadow-blue-500/20'
                                        : 'bg-slate-800/50 border-slate-700 hover:border-slate-600 hover:bg-slate-800/70'
                                    }
                                `}
                            >
                                <div className="flex items-start justify-between mb-2">
                                    <div className="flex items-center gap-2">
                                        <span className="text-2xl">{getOSIcon(agent.os_version)}</span>
                                        <div>
                                            <div className="font-semibold text-white text-sm">{agent.hostname}</div>
                                            <div className="text-xs text-slate-400">{agent.ip_address || 'Unknown'}</div>
                                        </div>
                                    </div>
                                    <div className={`w-2 h-2 rounded-full ${agent.status === 'online' ? 'bg-green-500 animate-pulse' : 'bg-red-500'}`} />
                                </div>
                                <div className="text-xs text-slate-500 flex items-center gap-1">
                                    <Clock className="w-3 h-3" />
                                    {formatLastSeen(agent.last_seen)}
                                </div>
                            </div>
                        ))}
                    </div>

                    {/* Agent Details */}
                    <div className="lg:col-span-2">
                        {selectedAgent ? (
                            <div className="bg-slate-800/30 rounded-lg p-6 border border-slate-700">
                                {/* Header */}
                                <div className="flex items-start justify-between mb-6 pb-4 border-b border-slate-700">
                                    <div className="flex items-center gap-3">
                                        <div className="text-4xl">{getOSIcon(selectedAgent.os_version)}</div>
                                        <div>
                                            <h3 className="text-2xl font-bold text-white">{selectedAgent.hostname}</h3>
                                            <div className="flex items-center gap-2 mt-1">
                                                <Activity className={`w-4 h-4 ${selectedAgent.status === 'online' ? 'text-green-500' : 'text-red-500'}`} />
                                                <span className={`text-sm font-semibold ${selectedAgent.status === 'online' ? 'text-green-400' : 'text-red-400'}`}>
                                                    {selectedAgent.status === 'online' ? 'Online' : 'Offline'}
                                                </span>
                                            </div>
                                        </div>
                                    </div>
                                </div>

                                {/* Details Grid */}
                                <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                                    {/* Network Info */}
                                    <div className="space-y-4">
                                        <div className="flex items-start gap-3">
                                            <Wifi className="w-5 h-5 text-blue-400 mt-1" />
                                            <div className="flex-1">
                                                <div className="text-xs text-slate-500 mb-1">IP Address</div>
                                                <div className="text-sm text-white font-mono bg-slate-900/50 px-3 py-2 rounded">
                                                    {selectedAgent.ip_address || 'Unknown'}
                                                </div>
                                            </div>
                                        </div>

                                        <div className="flex items-start gap-3">
                                            <Monitor className="w-5 h-5 text-purple-400 mt-1" />
                                            <div className="flex-1">
                                                <div className="text-xs text-slate-500 mb-1">Hostname</div>
                                                <div className="text-sm text-white font-medium">
                                                    {selectedAgent.hostname}
                                                </div>
                                            </div>
                                        </div>
                                    </div>

                                    {/* System Info */}
                                    <div className="space-y-4">
                                        <div className="flex items-start gap-3">
                                            <HardDrive className="w-5 h-5 text-orange-400 mt-1" />
                                            <div className="flex-1">
                                                <div className="text-xs text-slate-500 mb-1">Operating System</div>
                                                <div className="text-sm text-white break-all">
                                                    {selectedAgent.os_version || 'Unknown'}
                                                </div>
                                            </div>
                                        </div>

                                        <div className="flex items-start gap-3">
                                            <Server className="w-5 h-5 text-green-400 mt-1" />
                                            <div className="flex-1">
                                                <div className="text-xs text-slate-500 mb-1">Agent Version</div>
                                                <div className="text-sm text-white font-mono">
                                                    {selectedAgent.agent_version || '1.0.0'}
                                                </div>
                                            </div>
                                        </div>
                                    </div>
                                </div>

                                {/* Last Seen */}
                                <div className="mt-6 pt-4 border-t border-slate-700">
                                    <div className="flex items-center gap-2 text-sm">
                                        <Clock className="w-4 h-4 text-slate-400" />
                                        <span className="text-slate-400">Last seen:</span>
                                        <span className="text-white font-medium">
                                            {selectedAgent.last_seen ? new Date(String(selectedAgent.last_seen).endsWith('Z') ? selectedAgent.last_seen : selectedAgent.last_seen + 'Z').toLocaleString() : 'Never'}
                                        </span>
                                    </div>
                                </div>

                                {/* Agent ID */}
                                <div className="mt-3">
                                    <div className="text-xs text-slate-500">Agent ID</div>
                                    <div className="text-xs text-slate-400 font-mono mt-1 break-all">
                                        {selectedAgent.id}
                                    </div>
                                </div>
                            </div>
                        ) : (
                            <div className="bg-slate-800/30 rounded-lg p-12 border border-slate-700 text-center">
                                <Monitor className="w-16 h-16 text-slate-600 mx-auto mb-4" />
                                <p className="text-slate-400">Select an agent to view details</p>
                            </div>
                        )}
                    </div>
                </div>
            )}
        </div>
    );
};

export default AgentListWithDetails;
