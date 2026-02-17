"""
Example: Generate Sample Alert Data

Demonstrates how to use the Q-GUARD alert data generator to create
synthetic SIEM/EDR security alerts for quantum optimization.
"""

import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from qguard.core.alert_generator import AlertGenerator
from qguard.core.risk_scorer import RiskScorer
from qguard.core.correlation_analyzer import CorrelationAnalyzer
from qguard.core.qubo_builder import QUBOBuilder


def main():
    """Generate sample alert data with full pipeline."""
    
    print("=" * 70)
    print("Q-GUARD Alert Data Generator - Example Usage")
    print("=" * 70)
    
    # Step 1: Initialize components
    print("\n[Step 1] Initializing components...")
    generator = AlertGenerator(config_path='config.yaml')
    scorer = RiskScorer()
    correlator = CorrelationAnalyzer()
    qubo_builder = QUBOBuilder()
    
    # Step 2: Generate alerts
    print("\n[Step 2] Generating synthetic security alerts...")
    num_alerts = 50  # Target for 50-qubit quantum simulation
    alerts = generator.generate_alerts(num_alerts=num_alerts)
    print(f"✓ Generated {len(alerts)} alerts")
    
    # Show statistics
    stats = generator.get_statistics(alerts)
    print(f"\nAlert Statistics:")
    print(f"  Severity Distribution: {stats['severity_distribution']}")
    print(f"  Total Investigation Time: {stats['total_investigation_time']:.1f} hours")
    print(f"  Critical Systems: {stats['critical_systems']}")
    print(f"  Requires Approval: {stats['requires_approval']}")
    
    # Step 3: Compute risk scores
    print("\n[Step 3] Computing risk scores...")
    alerts = scorer.compute_all_risks(alerts)
    risk_dist = scorer.get_risk_distribution(alerts)
    print(f"✓ Risk scores computed")
    print(f"  Risk Range: [{risk_dist['min_risk']:.1f}, {risk_dist['max_risk']:.1f}]")
    print(f"  Average Risk: {risk_dist['avg_risk']:.1f}")
    print(f"  Total Risk: {risk_dist['total_risk']:.1f}")
    
    # Show top 5 highest risk alerts
    print(f"\n  Top 5 Highest Risk Alerts:")
    top_alerts = scorer.rank_alerts_by_risk(alerts)[:5]
    for i, alert in enumerate(top_alerts, 1):
        print(f"    {i}. [{alert.alert_id}] {alert.alert_name:35s} "
              f"Risk={alert.risk_score:5.1f} (Severity={alert.severity}, "
              f"Criticality={alert.asset_criticality})")
    
    # Step 4: Build correlation matrix
    print("\n[Step 4] Building correlation matrix...")
    correlation_matrix = correlator.build_matrix(alerts)
    corr_stats = correlator.get_matrix_statistics(correlation_matrix, alerts)
    print(f"✓ Correlation matrix built ({corr_stats['matrix_size'][0]}×{corr_stats['matrix_size'][1]})")
    print(f"  Attack Chains Detected: {corr_stats['attack_chains']}")
    print(f"  Redundant Pairs: {corr_stats['redundant_pairs']}")
    print(f"  Matrix Density: {corr_stats['density']*100:.1f}%")
    
    # Visualize strong correlations
    correlator.visualize_correlations(correlation_matrix, alerts)
    
    # Step 5: Build QUBO matrix
    print("\n[Step 5] Building QUBO matrix...")
    qubo_matrix = qubo_builder.build_qubo(alerts, correlation_matrix)
    print(f"✓ QUBO matrix constructed")
    
    # Print QUBO summary
    qubo_builder.print_qubo_summary(qubo_matrix, alerts)
    
    # Step 6: Export data
    print("\n[Step 6] Exporting data...")
    output_dir = Path("generated_data")
    output_dir.mkdir(exist_ok=True)
    
    # Export alerts
    generator.export_csv(alerts, f"{output_dir}/alerts_{num_alerts}.csv")
    generator.export_json(alerts, f"{output_dir}/alerts_{num_alerts}.json")
    
    # Export correlation matrix
    correlator.export_matrix(correlation_matrix, f"{output_dir}/correlation_{num_alerts}.csv")
    
    # Export QUBO matrix
    qubo_builder.export_qubo(qubo_matrix, f"{output_dir}/qubo_{num_alerts}.csv")
    
    print("\n" + "=" * 70)
    print("✓ Data generation complete!")
    print("=" * 70)
    print(f"\nFiles created in '{output_dir}/':")
    print(f"  - alerts_{num_alerts}.csv (alert data)")
    print(f"  - alerts_{num_alerts}.json (alert data)")
    print(f"  - correlation_{num_alerts}.csv (correlation matrix)")
    print(f"  - qubo_{num_alerts}.csv (QUBO matrix)")
    print(f"\nNext steps:")
    print(f"  1. Use QUBO matrix for QAOA optimization on Fujitsu simulator")
    print(f"  2. Compare quantum solution vs classical baselines")
    print(f"  3. Validate constraint satisfaction")
    

if __name__ == "__main__":
    main()
