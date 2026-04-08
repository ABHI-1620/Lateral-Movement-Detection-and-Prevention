import React, { useState, useMemo } from 'react';
import { AlertTriangle, ChevronLeft, ChevronRight } from 'lucide-react';

const AlertFeed = ({ alerts }) => {
    const [currentPage, setCurrentPage] = useState(1);
    const itemsPerPage = 5;

    // Calculate pagination
    const totalPages = Math.ceil(alerts.length / itemsPerPage);
    const startIndex = (currentPage - 1) * itemsPerPage;
    const endIndex = startIndex + itemsPerPage;
    const currentAlerts = useMemo(() => alerts.slice(startIndex, endIndex), [alerts, startIndex, endIndex]);

    // Reset to page 1 when alerts change significantly
    useMemo(() => {
        if (currentPage > totalPages && totalPages > 0) {
            setCurrentPage(1);
        }
    }, [totalPages, currentPage]);

    const handlePrevPage = () => {
        setCurrentPage(prev => Math.max(1, prev - 1));
    };

    const handleNextPage = () => {
        setCurrentPage(prev => Math.min(totalPages, prev + 1));
    };

    return (
        <div className="bg-slate-800 p-4 rounded-lg shadow-lg h-full flex flex-col">
            <h2 className="text-xl font-bold mb-4 flex items-center text-slate-100">
                <AlertTriangle className="mr-2 text-yellow-500" /> Live Alerts
            </h2>

            {/* Alerts List */}
            <div className="space-y-3 flex-1 overflow-y-auto">
                {alerts.length === 0 ? (
                    <div className="text-slate-500 text-center py-4">No active alerts</div>
                ) : (
                    currentAlerts.map((alert, idx) => (
                        <div key={startIndex + idx} className="bg-slate-700 p-3 rounded border-l-4 border-red-500 hover:bg-slate-600 transition-colors">
                            <div className="flex justify-between items-start">
                                <h3 className="font-semibold text-red-400">{alert.title}</h3>
                                <span className="text-xs text-slate-400">{new Date(alert.timestamp).toLocaleString()}</span>
                            </div>
                            <p className="text-sm text-slate-300 mt-1">{alert.description}</p>
                            <div className="mt-2 flex gap-2">
                                <span className="text-xs px-2 py-1 bg-slate-900 rounded text-slate-400 uppercase">{alert.severity}</span>
                                {alert.agent_id && <span className="text-xs px-2 py-1 bg-slate-900 rounded text-blue-400 font-mono">Agent: {alert.agent_id}</span>}
                            </div>
                        </div>
                    ))
                )}
            </div>

            {/* Pagination Controls */}
            {alerts.length > itemsPerPage && (
                <div className="mt-4 pt-4 border-t border-slate-700">
                    <div className="text-sm text-slate-400 mb-3 text-center">
                        Showing {startIndex + 1}-{Math.min(endIndex, alerts.length)} of {alerts.length}
                    </div>
                    <div className="flex items-center justify-center gap-1">
                        {/* Previous Button */}
                        <button
                            onClick={handlePrevPage}
                            disabled={currentPage === 1}
                            className="p-2 rounded bg-slate-700 hover:bg-slate-600 disabled:opacity-30 disabled:cursor-not-allowed transition-colors"
                            aria-label="Previous page"
                            title="Previous"
                        >
                            <ChevronLeft size={16} />
                        </button>

                        {/* Page Numbers */}
                        {(() => {
                            const pageNumbers = [];
                            const maxVisiblePages = 5;

                            if (totalPages <= maxVisiblePages) {
                                // Show all pages if total is small
                                for (let i = 1; i <= totalPages; i++) {
                                    pageNumbers.push(i);
                                }
                            } else {
                                // Show pages with ellipsis
                                if (currentPage <= 3) {
                                    // Near start: 1 2 3 4 ... 7
                                    for (let i = 1; i <= 4; i++) pageNumbers.push(i);
                                    pageNumbers.push('...');
                                    pageNumbers.push(totalPages);
                                } else if (currentPage >= totalPages - 2) {
                                    // Near end: 1 ... 4 5 6 7
                                    pageNumbers.push(1);
                                    pageNumbers.push('...');
                                    for (let i = totalPages - 3; i <= totalPages; i++) pageNumbers.push(i);
                                } else {
                                    // Middle: 1 ... 3 4 5 ... 7
                                    pageNumbers.push(1);
                                    pageNumbers.push('...');
                                    for (let i = currentPage - 1; i <= currentPage + 1; i++) pageNumbers.push(i);
                                    pageNumbers.push('...');
                                    pageNumbers.push(totalPages);
                                }
                            }

                            return pageNumbers.map((page, idx) => {
                                if (page === '...') {
                                    return (
                                        <span key={`ellipsis-${idx}`} className="px-2 text-slate-500">
                                            •••
                                        </span>
                                    );
                                }

                                const isActive = page === currentPage;
                                return (
                                    <button
                                        key={page}
                                        onClick={() => setCurrentPage(page)}
                                        className={`min-w-[32px] h-8 px-2 rounded text-sm font-medium transition-colors ${isActive
                                            ? 'bg-blue-600 text-white'
                                            : 'bg-slate-700 text-slate-300 hover:bg-slate-600'
                                            }`}
                                        aria-label={`Go to page ${page}`}
                                        aria-current={isActive ? 'page' : undefined}
                                    >
                                        {page}
                                    </button>
                                );
                            });
                        })()}

                        {/* Next Button */}
                        <button
                            onClick={handleNextPage}
                            disabled={currentPage === totalPages}
                            className="p-2 rounded bg-slate-700 hover:bg-slate-600 disabled:opacity-30 disabled:cursor-not-allowed transition-colors"
                            aria-label="Next page"
                            title="Next"
                        >
                            <ChevronRight size={16} />
                        </button>
                    </div>
                </div>
            )}
        </div>
    );
};

export default AlertFeed;

