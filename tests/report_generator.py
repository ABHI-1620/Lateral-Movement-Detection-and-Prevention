"""
Report Generator for Evaluation Results
Creates formatted reports, charts, and tables for academic documentation.
"""
import json
import matplotlib.pyplot as plt
import matplotlib
matplotlib.use('Agg')  # Non-interactive backend
from datetime import datetime
from typing import Dict, List, Any
import os

class ReportGenerator:
    """Generates comprehensive evaluation reports with visualizations."""
    
    def __init__(self, results_file: str = None):
        self.results_file = results_file
        self.results = None
        
        if results_file and os.path.exists(results_file):
            with open(results_file, 'r') as f:
                self.results = json.load(f)
    
    def generate_full_report(self, output_dir: str = "reports"):
        """Generate complete report with all visualizations."""
        os.makedirs(output_dir, exist_ok=True)
        
        print(f"Generating evaluation report in {output_dir}/...")
        
        # Generate markdown report
        markdown_report = self.generate_markdown()
        report_path = os.path.join(output_dir, "evaluation_report.md")
        with open(report_path, 'w') as f:
            f.write(markdown_report)
        print(f"✓ Markdown report: {report_path}")
        
        # Generate charts
        if self.results:
            self.generate_accuracy_chart(output_dir)
            self.generate_latency_chart(output_dir)
            self.generate_scenario_comparison(output_dir)
        
        print(f"\n✓ Report generation complete!")
        return report_path
    
    def generate_markdown(self) -> str:
        """Generate markdown format report."""
        report = []
        report.append("# Lateral Movement Detection System - Evaluation Report\n")
        report.append(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        report.append("---\n\n")
        
        # Executive Summary
        report.append("## Executive Summary\n\n")
        if self.results:
            total_scenarios = len(self.results)
            passed = sum(1 for r in self.results if r.get('result', {}).get('verdict') == 'PASS')
            report.append(f"- **Total Test Scenarios:** {total_scenarios}\n")
            report.append(f"- **Passed:** {passed}/{total_scenarios} ({passed/total_scenarios*100:.1f}%)\n")
            report.append(f"- **Test Duration:** {self._calculate_total_duration()}ms\n\n")
        
        # Detection Rules Summary
        report.append("## Detection Rules Implemented\n\n")
        report.append("| Rule ID | Name | Severity | Category | Status |\n")
        report.append("|---------|------|----------|----------|--------|\n")
        
        rules = [
            ("PV-001", "Workstation to DC Pivot", "Critical", "Pivot", "✓"),
            ("PV-002", "Server-to-Server Lateral", "High", "Lateral", "✓"),
            ("PV-003", "Workstation Direct DC Access", "Critical", "Policy Violation", "✓"),
            ("PV-004", "Authentication Burst", "High", "Credential Attack", "✓"),
            ("PV-005", "SMB/RDP Connection Spike", "High", "Lateral", "✓"),
            ("PV-006", "Off-Hours Admin Login", "Medium", "Suspicious Timing", "✓"),
            ("PV-007", "First-Time Admin Access", "Medium", "Anomaly", "✓"),
            ("PV-008", "Repeated NTLM Usage", "High", "Credential Attack", "✓"),
            ("PV-009", "Cross-Subnet Movement", "High", "Lateral", "✓"),
            ("CR-001", "Credential Reuse", "Medium", "Credential Reuse", "✓"),
        ]
        
        for rule in rules:
            report.append(f"| {rule[0]} | {rule[1]} | {rule[2]} | {rule[3]} | {rule[4]} |\n")
        report.append("\n")
        
        # Test Scenarios
        report.append("## Test Scenario Results\n\n")
        if self.results:
            for idx, result in enumerate(self.results, 1):
                scenario_name = result.get('scenario', f'Scenario {idx}')
                verdict = result.get('result', {}).get('verdict', 'N/A')
                exec_time = result.get('execution_time_ms', 0)
                
                report.append(f"### {idx}. {scenario_name}\n\n")
                report.append(f"- **Verdict:** {verdict}\n")
                report.append(f"- **Execution Time:** {exec_time:.2f}ms\n")
                
                # Metrics
                metrics = result.get('metrics', {})
                if metrics:
                    accuracy = metrics.get('accuracy', {})
                    if accuracy:
                        report.append(f"- **Precision:** {accuracy.get('precision', 0):.2%}\n")
                        report.append(f"- **Recall:** {accuracy.get('recall', 0):.2%}\n")
                        report.append(f"- **F1 Score:** {(2 * accuracy.get('precision', 0) * accuracy.get('recall', 0)) / (accuracy.get('precision', 0) + accuracy.get('recall', 0)) if (accuracy.get('precision', 0) + accuracy.get('recall', 0)) > 0 else 0:.2%}\n")
                
                report.append("\n")
        
        # Performance Metrics
        report.append("## System Performance\n\n")
        report.append("### Resource Usage\n\n")
        if self.results:
            avg_cpu = self._calculate_avg_metric('system', 'avg_cpu_percent')
            avg_mem = self._calculate_avg_metric('system', 'avg_memory_percent')
            report.append(f"- **Average CPU Usage:** {avg_cpu:.1f}%\n")
            report.append(f"- **Average Memory Usage:** {avg_mem:.1f}%\n\n")
        
        report.append("### Detection Latency\n\n")
        if self.results:
            avg_latency = self._calculate_avg_metric('detection', 'avg_detection_time_ms')
            report.append(f"- **Average Detection Time:** {avg_latency:.2f}ms\n\n")
        
        # Accuracy Summary
        report.append("## Detection Accuracy\n\n")
        if self.results:
            tp = sum(r.get('metrics', {}).get('accuracy', {}).get('true_positives', 0) for r in self.results)
            fp = sum(r.get('metrics', {}).get('accuracy', {}).get('false_positives', 0) for r in self.results)
            fn = sum(r.get('metrics', {}).get('accuracy', {}).get('false_negatives', 0) for r in self.results)
            tn = sum(r.get('metrics', {}).get('accuracy', {}).get('true_negatives', 0) for r in self.results)
            
            report.append("| Metric | Count |\n")
            report.append("|--------|-------|\n")
            report.append(f"| True Positives | {tp} |\n")
            report.append(f"| False Positives | {fp} |\n")
            report.append(f"| True Negatives | {tn} |\n")
            report.append(f"| False Negatives | {fn} |\n\n")
            
            precision = tp / (tp + fp) if (tp + fp) > 0 else 0
            recall = tp / (tp + fn) if (tp + fn) > 0 else 0
            f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
            
            report.append(f"- **Overall Precision:** {precision:.2%}\n")
            report.append(f"- **Overall Recall:** {recall:.2%}\n")
            report.append(f"- **Overall F1 Score:** {f1:.2%}\n\n")
        
        # Limitations & Future Work
        report.append("## Limitations\n\n")
        report.append("1. **Host Role Detection:** Currently uses hostname pattern matching (e.g., 'DC', 'SRV') which may not work in all environments.\n")
        report.append("2. **Time Window Dependency:** Graph-based detection relies on 15-minute windows; slow attacks may evade detection.\n")
        report.append("3. **Historical Baseline:** First-time access detection requires 30-day baseline (currently disabled).\n")
        report.append("4. **Network Visibility:** Limited to authentication logs; doesn't capture all lateral movement techniques.\n")
        report.append("5. **Enforcement Scope:** Firewall rules only; no process or user-level isolation.\n\n")
        
        report.append("## Future Enhancements\n\n")
        report.append("1. **Active Directory Integration:** Automatic host role mapping via LDAP/AD queries.\n")
        report.append("2. **SIEM Integration:** Export alerts to Splunk, ELK, or other SIEM platforms.\n")
        report.append("3. **Machine Learning:** Behavioral baselining and anomaly detection for zero-day threats.\n")
        report.append("4. **Extended Protocols:** Detection for WMI, PowerShell Remoting, DCOM-based lateral movement.\n")
        report.append("5. **Microsegmentation:** Integration with SDN for dynamic network isolation.\n")
        report.append("6. **Threat Intelligence:** IoC feeds for known attacker tools and TTPs.\n\n")
        
        report.append("---\n")
        report.append(f"*Report generated by Lateral Movement Detection System v1.0*\n")
        
        return "".join(report)
    
    def generate_accuracy_chart(self, output_dir: str):
        """Generate accuracy metrics bar chart."""
        if not self.results:
            return
        
        tp = sum(r.get('metrics', {}).get('accuracy', {}).get('true_positives', 0) for r in self.results)
        fp = sum(r.get('metrics', {}).get('accuracy', {}).get('false_positives', 0) for r in self.results)
        fn = sum(r.get('metrics', {}).get('accuracy', {}).get('false_negatives', 0) for r in self.results)
        tn = sum(r.get('metrics', {}).get('accuracy', {}).get('true_negatives', 0) for r in self.results)
        
        categories = ['True\nPositives', 'False\nPositives', 'True\nNegatives', 'False\nNegatives']
        values = [tp, fp, tn, fn]
        colors = ['#2ecc71', '#e74c3c', '#3498db', '#f39c12']
        
        plt.figure(figsize=(10, 6))
        bars = plt.bar(categories, values, color=colors, alpha=0.8, edgecolor='black')
        
        # Add value labels on bars
        for bar in bars:
            height = bar.get_height()
            plt.text(bar.get_x() + bar.get_width()/2., height,
                    f'{int(height)}',
                    ha='center', va='bottom', fontsize=12, fontweight='bold')
        
        plt.title('Detection Accuracy Metrics', fontsize=16, fontweight='bold')
        plt.ylabel('Count', fontsize=12)
        plt.grid(axis='y', alpha=0.3, linestyle='--')
        plt.tight_layout()
        
        chart_path = os.path.join(output_dir, 'accuracy_metrics.png')
        plt.savefig(chart_path, dpi=300, bbox_inches='tight')
        plt.close()
        print(f"✓ Accuracy chart: {chart_path}")
    
    def generate_latency_chart(self, output_dir: str):
        """Generate detection latency chart."""
        if not self.results:
            return
        
        scenarios = [r.get('scenario', f'Scenario {i+1}') for i, r in enumerate(self.results)]
        latencies = [r.get('execution_time_ms', 0) for r in self.results]
        
        plt.figure(figsize=(12, 6))
        bars = plt.bar(range(len(scenarios)), latencies, color='#3498db', alpha=0.8, edgecolor='black')
        
        plt.title('Detection Latency by Scenario', fontsize=16, fontweight='bold')
        plt.xlabel('Test Scenario', fontsize=12)
        plt.ylabel('Execution Time (ms)', fontsize=12)
        plt.xticks(range(len(scenarios)), [f'S{i+1}' for i in range(len(scenarios))], fontsize=10)
        plt.grid(axis='y', alpha=0.3, linestyle='--')
        
        # Add value labels
        for i, bar in enumerate(bars):
            height = bar.get_height()
            plt.text(bar.get_x() + bar.get_width()/2., height,
                    f'{latencies[i]:.1f}ms',
                    ha='center', va='bottom', fontsize=9)
        
        plt.tight_layout()
        
        chart_path = os.path.join(output_dir, 'latency_chart.png')
        plt.savefig(chart_path, dpi=300, bbox_inches='tight')
        plt.close()
        print(f"✓ Latency chart: {chart_path}")
    
    def generate_scenario_comparison(self, output_dir: str):
        """Generate scenario comparison table visualization."""
        if not self.results:
            return
        
        scenarios = [r.get('scenario', f'S{i+1}')[:30] for i, r in enumerate(self.results)]
        verdicts = [r.get('result', {}).get('verdict', 'N/A') for r in self.results]
        
        # Create color map
        colors = []
        for v in verdicts:
            if v == 'PASS':
                colors.append('#2ecc71')
            elif v == 'FAIL':
                colors.append('#e74c3c')
            else:
                colors.append('#95a5a6')
        
        plt.figure(figsize=(10, 6))
        plt.barh(scenarios, [1]*len(scenarios), color=colors, alpha=0.8, edgecolor='black')
        
        plt.title('Test Scenario Results', fontsize=16, fontweight='bold')
        plt.xlabel('Result', fontsize=12)
        plt.xticks([])
        plt.grid(axis='x', alpha=0.3)
        
        # Add verdict labels
        for i, (scenario, verdict) in enumerate(zip(scenarios, verdicts)):
            plt.text(0.5, i, verdict, ha='center', va='center', 
                    fontsize=12, fontweight='bold', color='white')
        
        plt.tight_layout()
        
        chart_path = os.path.join(output_dir, 'scenario_comparison.png')
        plt.savefig(chart_path, dpi=300, bbox_inches='tight')
        plt.close()
        print(f"✓ Scenario comparison: {chart_path}")
    
    def _calculate_total_duration(self) -> float:
        """Calculate total test duration."""
        if not self.results:
            return 0
        return sum(r.get('execution_time_ms', 0) for r in self.results)
    
    def _calculate_avg_metric(self, category: str, metric: str) -> float:
        """Calculate average of a specific metric across all results."""
        if not self.results:
            return 0
        
        values = []
        for r in self.results:
            val = r.get('metrics', {}).get(category, {}).get(metric, 0)
            if val > 0:
                values.append(val)
        
        return sum(values) / len(values) if values else 0


if __name__ == "__main__":
    import sys
    
    if len(sys.argv) > 1:
        results_file = sys.argv[1]
        generator = ReportGenerator(results_file)
        generator.generate_full_report()
    else:
        # Generate report with sample data
        generator = ReportGenerator()
        generator.generate_full_report()
        print("\n[NOTE] Run with evaluation results file: python report_generator.py <results.json>")
