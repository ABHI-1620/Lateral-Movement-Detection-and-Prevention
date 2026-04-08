import React, { useState, useEffect } from 'react';
import AlertFeed from './AlertFeed';
import AttackGraph from './AttackGraph';
import AuthEventsFeed from './AuthEventsFeed';
import NetworkConnectionsTable from './NetworkConnectionsTable';
import HostDetailsPanel from './HostDetailsPanel';
import { Activity, Server, Shield } from 'lucide-react';
import axios from 'axios';

const API_URL = "http://localhost:8001/api/v1";

const Dashboard = () => {
    const [alerts, setAlerts] = useState([]);
    const [stats, setStats] = useState({ agents: 0, critical: 0 });
    const [lastUpdate, setLastUpdate] = useState(Date.now());
    const [selectedAgentId, setSelectedAgentId] = useState(null);
    const [hostDetails, setHostDetails] = useState(null);
    const [hosts, setHosts] = useState([]);

    useEffect(() => {
        // Initial fetch
        fetchData();

        // WebSocket Connection
        const ws = new WebSocket("ws://localhost:8001/api/v1/ws");

        ws.onopen = () => {
            console.log("Connected to WebSocket");
        };

        ws.onmessage = (event) => {
            const message = JSON.parse(event.data);
            if (message.type === "ALERT") {
                const newAlert = message.data;
                setAlerts(prev => [newAlert, ...prev]);
                setLastUpdate(Date.now());
                if (newAlert.severity === 'high') {
                    setStats(prev => ({ ...prev, critical: prev.critical + 1 }));
                }
            }
        };

        ws.onclose = () => console.log("WebSocket Disconnected");

        // Poll for stats refresh every 5 seconds for real-time updates
        const interval = setInterval(fetchData, 5000);

        return () => {
            ws.close();
            clearInterval(interval);
        };
    }, []);

    useEffect(() => {
        if (selectedAgentId) {
            fetchHostDetails();
        }
    }, [selectedAgentId]);

    const fetchHostDetails = async () => {
        if (!selectedAgentId) return;

        try {
            const response = await axios.get(`${API_URL}/hosts/${selectedAgentId}`);
            setHostDetails(response.data);
        } catch (error) {
            console.error('Error fetching host details:', error);
        }
    };

    const fetchData = async () => {
        try {
            const alertRes = await axios.get(`${API_URL}/alerts`);
            setAlerts(alertRes.data);

            const hostRes = await axios.get(`${API_URL}/hosts`);
            const hostsData = hostRes.data.hosts || hostRes.data || [];

            // Store all hosts for display
            setHosts(hostsData);

            setStats({
                agents: hostsData.length,
                critical: alertRes.data.filter(a => a.severity === 'high').length
            });

            // Set the first agent as selected for HostDetailsPanel
            // Backend returns 'id' not 'agent_id'
            if (hostsData.length > 0 && !selectedAgentId) {
                setSelectedAgentId(hostsData[0].id);
            }
        } catch (e) {
            console.error("Fetch error", e);
        }
    };

    return (
        <div className="min-h-screen bg-gradient-to-br from-slate-950 via-slate-900 to-slate-950 p-6">
            {/* Header */}
            <div className="mb-6">
                <h1 className="text-3xl font-bold text-white mb-2">Lateral Movement Detection</h1>
                <p className="text-slate-400">System monitoring active using Graph Correlation Engine (v1.0)</p>
            </div>

            {/* Top Stats Row */}
            <div className="grid grid-cols-3 gap-4 mb-6">
                <div className="bg-slate-900/50 rounded-xl p-4 border border-slate-800">
                    <div className="flex items-center gap-2 mb-2">
                        <Server className="w-5 h-5 text-blue-400" />
                        <p className="text-slate-400 text-sm">Active Agents</p>
                    </div>
                    <p className="text-2xl font-bold text-white">{stats.agents}</p>
                    {hosts.length > 0 && (
                        <div className="mt-2 space-y-1">
                            {hosts.map(host => (
                                <div key={host.id} className="flex items-center gap-2">
                                    <div className="relative">
                                        <span className="text-sm">
                                            {host.os_version?.includes('Windows') ? '🪟' :
                                                host.os_version?.includes('Linux') ? '🐧' : '💻'}
                                        </span>
                                        {/* Online status indicator */}
                                        <span className="absolute -top-1 -right-1 flex h-2 w-2">
                                            <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-green-400 opacity-75"></span>
                                            <span className="relative inline-flex rounded-full h-2 w-2 bg-green-500"></span>
                                        </span>
                                    </div>
                                    <p className="text-xs text-slate-400">{host.hostname}</p>
                                    <span className="text-xs text-green-400 ml-auto">●</span>
                                </div>
                            ))}
                        </div>
                    )}
                    {hosts.length === 0 && (
                        <p className="text-xs text-slate-500 mt-2">No active agents</p>
                    )}
                </div>

                <div className="bg-slate-900/50 rounded-xl p-4 border border-slate-800 flex items-center gap-4">
                    <div className="p-3 bg-red-600/20 rounded-lg">
                        <Shield className="w-6 h-6 text-red-400" />
                    </div>
                    <div>
                        <p className="text-slate-400 text-sm">Critical Alerts</p>
                        <p className="text-2xl font-bold text-white">{stats.critical}</p>
                    </div>
                </div>

                <div className="bg-slate-900/50 rounded-xl p-4 border border-slate-800">
                    <HostDetailsPanel agentId={selectedAgentId} />
                </div>
            </div>

            {/* Telemetry Row */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
                <AuthEventsFeed />
                <NetworkConnectionsTable />
            </div>

            {/* Graph and Alerts Row */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                <div className="lg:col-span-2">
                    <div className="bg-slate-900/50 rounded-xl p-4 border border-slate-800 h-[400px]">
                        <h2 className="text-xl font-bold text-white mb-4">Attack Graph Visualization</h2>
                        <AttackGraph updateTrigger={lastUpdate} />
                    </div>

                    <div className="mt-6 bg-slate-900/50 rounded-xl p-4 border border-slate-800">
                        <h2 className="text-xl font-bold text-white mb-4">⚡ Recent Activity</h2>
                        <p className="text-slate-400 text-sm">System monitoring active using Graph Correlation Engine (v1.0)</p>
                    </div>
                </div>

                <div>
                    <AlertFeed alerts={alerts} />
                </div>
            </div>
        </div>
    );
};

export default Dashboard;
