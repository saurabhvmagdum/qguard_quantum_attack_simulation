"""
QUBO Builder

Constructs QUBO (Quadratic Unconstrained Binary Optimization) matrices
from alerts, risk scores, correlations, and constraints.
"""

import numpy as np
from typing import List, Dict, Optional, Tuple
from .alert_generator import Alert
import yaml
from pathlib import Path


class QUBOBuilder:
    """Builds QUBO matrices for quantum optimization."""
    
    def __init__(self, config_path: str = "config.yaml"):
        """Initialize the QUBO builder.
        
        Args:
            config_path: Path to configuration file
        """
        self.config_path = Path(config_path)
        self.config = self._load_config()
        self.qubo_params = self.config.get('qubo_parameters', {})
    
    def _load_config(self) -> Dict:
        """Load configuration from YAML file."""
        if not self.config_path.exists():
            return {
                'qubo_parameters': {
                    'lambda_budget': 0.1,
                    'lambda_critical': 500,
                    'lambda_dependency': 250
                },
                'constraints': {
                    'analyst_budget_hours': 40
                }
            }
        
        with open(self.config_path, 'r') as f:
            return yaml.safe_load(f)
    
    def build_qubo(self, alerts: List[Alert], correlation_matrix: np.ndarray) -> np.ndarray:
        """Build QUBO matrix from alerts and correlations.
        
        QUBO formulation:
        minimize: Σᵢ Q_ii * x_i + Σᵢ<ⱼ Q_ij * x_i * x_j
        
        where x_i ∈ {0, 1} indicates "select alert i for investigation"
        
        Args:
            alerts: List of Alert objects with risk scores
            correlation_matrix: N×N correlation matrix
        
        Returns:
            N×N QUBO matrix
        """
        n = len(alerts)
        Q = np.zeros((n, n))
        
        # Get penalty weights from config
        lambda_budget = self.qubo_params.get('lambda_budget', 0.1)
        lambda_critical = self.qubo_params.get('lambda_critical', 500)
        budget = self.config.get('constraints', {}).get('analyst_budget_hours', 40)
        
        # Step 1: Diagonal terms (individual alert objective)
        for i in range(n):
            alert = alerts[i]
            
            # Objective: maximize risk reduction → minimize negative risk
            Q[i, i] = -alert.risk_score
            
            # Budget constraint penalty: λ₁(t_i² - 2B*t_i)
            t_i = alert.investigation_time
            Q[i, i] += lambda_budget * (t_i**2 - 2*budget*t_i)
            
            # Critical system constraint penalty (if outside maintenance window)
            if alert.is_critical_system:
                # High penalty effectively forbids selection
                Q[i, i] += lambda_critical
        
        # Step 2: Off-diagonal terms (pairwise interactions)
        for i in range(n):
            for j in range(i + 1, n):
                # Correlation term (synergy or redundancy)
                Q[i, j] = -correlation_matrix[i, j]  # Negate because we minimize
                
                # Budget constraint coupling: 2 * λ₁ * t_i * t_j
                t_i = alerts[i].investigation_time
                t_j = alerts[j].investigation_time
                Q[i, j] += 2 * lambda_budget * t_i * t_j
                
                # Make symmetric
                Q[j, i] = Q[i, j]
        
        return Q
    
    def qubo_to_ising(self, Q: np.ndarray) -> Tuple[np.ndarray, np.ndarray, float]:
        """Convert QUBO to Ising Hamiltonian.
        
        QUBO: x ∈ {0, 1}
        Ising: z ∈ {-1, +1}
        
        Transformation: x_i = (1 - z_i) / 2
        
        Args:
            Q: QUBO matrix
        
        Returns:
            Tuple of (h, J, offset) where:
            - h: linear coefficients
            - J: quadratic coefficients
            - offset: constant term
        """
        n = Q.shape[0]
        
        # Linear terms (h)
        h = np.zeros(n)
        for i in range(n):
            h[i] = -Q[i, i] / 2
            for j in range(n):
                if i != j:
                    h[i] -= Q[i, j] / 4
        
        # Quadratic terms (J)
        J = np.zeros((n, n))
        for i in range(n):
            for j in range(i + 1, n):
                J[i, j] = Q[i, j] / 4
                J[j, i] = J[i, j]
        
        # Offset (constant term)
        offset = np.sum(Q) / 4
        
        return h, J, offset
    
    def validate_solution(self, solution: np.ndarray, alerts: List[Alert]) -> Dict:
        """Validate a solution bitstring against constraints.
        
        Args:
            solution: Binary solution vector (0/1)
            alerts: List of alerts
        
        Returns:
            Dictionary with validation results
        """
        selected_indices = np.where(solution == 1)[0]
        selected_alerts = [alerts[i] for i in selected_indices]
        
        # Calculate total investigation time
        total_time = sum(a.investigation_time for a in selected_alerts)
        budget = self.config.get('constraints', {}).get('analyst_budget_hours', 40)
        
        # Check critical system violations
        critical_violations = [a for a in selected_alerts if a.is_critical_system]
        
        # Calculate total risk reduction
        total_risk = sum(a.risk_score for a in selected_alerts)
        
        return {
            'num_selected': len(selected_alerts),
            'total_investigation_time': round(total_time, 2),
            'budget': budget,
            'budget_satisfied': total_time <= budget,
            'budget_utilization': round(total_time / budget * 100, 1),
            'critical_system_violations': len(critical_violations),
            'total_risk_reduction': round(total_risk, 2),
            'selected_alert_ids': [a.alert_id for a in selected_alerts],
        }
    
    def export_qubo(self, Q: np.ndarray, filename: str) -> None:
        """Export QUBO matrix to CSV file.
        
        Args:
            Q: QUBO matrix
            filename: Output CSV filename
        """
        output_path = Path(filename)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        np.savetxt(output_path, Q, delimiter=',', fmt='%.4f')
        print(f"Exported QUBO matrix ({Q.shape[0]}×{Q.shape[1]}) to {output_path}")
    
    def get_qubo_statistics(self, Q: np.ndarray) -> Dict:
        """Get statistics about the QUBO matrix.
        
        Args:
            Q: QUBO matrix
        
        Returns:
            Dictionary of statistics
        """
        n = Q.shape[0]
        
        # Count non-zero elements
        nonzero_diagonal = np.count_nonzero(np.diag(Q))
        nonzero_offdiagonal = np.count_nonzero(Q - np.diag(np.diag(Q)))
        
        upper_triangle = Q[np.triu_indices_from(Q, k=1)]
        
        return {
            'matrix_size': n,
            'total_elements': n * n,
            'nonzero_diagonal': int(nonzero_diagonal),
            'nonzero_offdiagonal': int(nonzero_offdiagonal),
            'total_nonzero': int(nonzero_diagonal + nonzero_offdiagonal),
            'density': float((nonzero_diagonal + nonzero_offdiagonal) / (n * n)),
            'min_value': float(np.min(Q)),
            'max_value': float(np.max(Q)),
            'diagonal_min': float(np.min(np.diag(Q))),
            'diagonal_max': float(np.max(np.diag(Q))),
            'offdiag_min': float(np.min(upper_triangle)),
            'offdiag_max': float(np.max(upper_triangle)),
        }
    
    def print_qubo_summary(self, Q: np.ndarray, alerts: List[Alert]) -> None:
        """Print a human-readable summary of the QUBO matrix.
        
        Args:
            Q: QUBO matrix
            alerts: Corresponding alerts
        """
        stats = self.get_qubo_statistics(Q)
        
        print(f"\n=== QUBO Matrix Summary ===")
        print(f"Size: {stats['matrix_size']}×{stats['matrix_size']}")
        print(f"Total elements: {stats['total_elements']}")
        print(f"Non-zero elements: {stats['total_nonzero']} ({stats['density']*100:.1f}% density)")
        print(f"Value range: [{stats['min_value']:.2f}, {stats['max_value']:.2f}]")
        print(f"Diagonal range: [{stats['diagonal_min']:.2f}, {stats['diagonal_max']:.2f}]")
        print(f"Off-diagonal range: [{stats['offdiag_min']:.2f}, {stats['offdiag_max']:.2f}]")
        
        # Show most attractive alerts (most negative diagonal)
        diag_values = np.diag(Q)
        most_attractive_idx = np.argsort(diag_values)[:5]
        
        print(f"\n=== Most Attractive Alerts (Most Negative Q_ii) ===")
        for idx in most_attractive_idx:
            alert = alerts[idx]
            print(f"  [{alert.alert_id}] {alert.alert_name:40s} "
                  f"Q_ii={diag_values[idx]:8.2f} (risk={alert.risk_score:.1f}, "
                  f"time={alert.investigation_time:.1f}h)")
        
        # Show most penalized alerts (most positive diagonal)
        most_penalized_idx = np.argsort(diag_values)[-5:][::-1]
        
        print(f"\n=== Most Penalized Alerts (Most Positive Q_ii) ===")
        for idx in most_penalized_idx:
            alert = alerts[idx]
            reason = "CRITICAL SYSTEM" if alert.is_critical_system else "HIGH COST"
            print(f"  [{alert.alert_id}] {alert.alert_name:40s} "
                  f"Q_ii={diag_values[idx]:8.2f} ({reason})")
