import React, { useState, useEffect, useCallback } from 'react';
import { Activity } from 'lucide-react';
import {
    BarChart, Bar, XAxis, YAxis, Tooltip,
    ResponsiveContainer, CartesianGrid
} from 'recharts';

const API = 'http://localhost:8001/api/v1';

const CustomTooltip = ({ active, payload, label }) => {
    if (!active || !payload || !payload.length) return null;
    const total = payload.reduce((sum, p) => sum + (p.value || 0), 0);
    return (
        <div className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs shadow-xl">
            <div className="font-bold text-white mb-1">{label}</div>
            <div className="text-slate-400 mb-1">{total} alert{total !== 1 ? 's' : ''}</div>
            {payload.map(p => p.value > 0 && (
                <div key={p.dataKey} style={{ color: p.fill }}>
                    {p.name}: {p.value}
                </div>
            ))}
        </div>
    );
};

const SEVERITY_BARS = [
    { key: 'critical', name: 'Critical', color: '#ef4444' },
    { key: 'high',     name: 'High',     color: '#f59e0b' },
    { key: 'medium',   name: 'Medium',   color: '#eab308' },
    { key: 'low',      name: 'Low',      color: '#3b82f6' },
];

const AlertHeatmap = () => {
    const [timeline, setTimeline] = useState([]);
    const [totalAlerts, setTotalAlerts] = useState(0);
    const [loading, setLoading] = useState(true);

    const fetchTimeline = useCallback(async () => {
        try {
            const r = await window.fetch(`${API}/alerts/timeline?hours=24`);
            const data = await r.json();
            const formatted = (data.timeline || []).map(slot => {
                const date = new Date(slot.hour + ':00:00Z');
                const h = date.getHours();
                return {
                    hour: `${h.toString().padStart(2, '0')}:00`,
                    critical: slot.critical || 0,
                    high:     slot.high     || 0,
                    medium:   slot.medium   || 0,
                    low:      slot.low      || 0,
                    total:    slot.total    || 0,
                };
            });
            setTimeline(formatted);
            setTotalAlerts(data.total_alerts || 0);
        } catch (e) {
            console.error(e);
        } finally {
            setLoading(false);
        }
    }, []);

    useEffect(() => {
        fetchTimeline();
        const id = setInterval(fetchTimeline, 30000);
        return () => clearInterval(id);
    }, [fetchTimeline]);

    const isEmpty = timeline.every(t => t.total === 0);

    return (
        <div className="bg-slate-900/50 rounded-xl p-4 border border-slate-800">
            <div className="flex items-center justify-between mb-4">
                <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                    <Activity className="w-4 h-4 text-blue-400" />
                    Alert Activity — Last 24 Hours
                </h3>
                <span className="text-xs text-slate-500">{totalAlerts} total alerts</span>
            </div>

            {loading ? (
                <div className="h-48 flex items-center justify-center text-slate-500 text-xs animate-pulse">
                    Loading…
                </div>
            ) : isEmpty ? (
                <div className="h-48 flex items-center justify-center text-slate-500 text-xs">
                    No alerts in the last 24 hours
                </div>
            ) : (
                <ResponsiveContainer width="100%" height={180}>
                    <BarChart
                        data={timeline}
                        margin={{ top: 4, right: 4, left: -28, bottom: 0 }}
                        barCategoryGap="20%"
                    >
                        <CartesianGrid
                            strokeDasharray="3 3"
                            stroke="#1e293b"
                            vertical={false}
                        />
                        <XAxis
                            dataKey="hour"
                            tick={{ fill: '#475569', fontSize: 9 }}
                            tickFormatter={(v, i) => i % 4 === 0 ? v : ''}
                            interval={0}
                            axisLine={{ stroke: '#1e293b' }}
                            tickLine={false}
                        />
                        <YAxis
                            tick={{ fill: '#475569', fontSize: 9 }}
                            axisLine={false}
                            tickLine={false}
                            allowDecimals={false}
                        />
                        <Tooltip
                            content={<CustomTooltip />}
                            cursor={{ fill: 'rgba(255,255,255,0.04)' }}
                        />
                        {SEVERITY_BARS.map(({ key, name, color }, i) => (
                            <Bar
                                key={key}
                                dataKey={key}
                                name={name}
                                stackId="a"
                                fill={color}
                                radius={i === SEVERITY_BARS.length - 1 ? [3, 3, 0, 0] : [0, 0, 0, 0]}
                            />
                        ))}
                    </BarChart>
                </ResponsiveContainer>
            )}

            {/* Legend */}
            {!loading && (
                <div className="flex items-center gap-4 mt-3 justify-end">
                    {SEVERITY_BARS.map(({ color, name }) => (
                        <div key={name} className="flex items-center gap-1.5">
                            <div className="w-2.5 h-2.5 rounded-sm" style={{ backgroundColor: color }} />
                            <span className="text-[10px] text-slate-500">{name}</span>
                        </div>
                    ))}
                </div>
            )}
        </div>
    );
};

export default AlertHeatmap;
