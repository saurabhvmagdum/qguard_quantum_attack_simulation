"""
Correlation Analyzer

Analyzes pairwise relationships between alerts to identify:
- Redundancy patterns (duplicate detections)
- Attack chain patterns (multi-stage attacks)
"""

import numpy as np
from typing import List, Dict, Tuple
from datetime import datetime, timedelta
from .alert_generator import Alert
import json
from pathlib import Path


class CorrelationAnalyzer:
    """Analyzes correlations between security alerts."""
    
    def __init__(self, attack_chains_path: str = "data/attack_chains.json"):
        """Initialize the correlation analyzer.
        
        Args:
            attack_chains_path: Path to attack chain definitions
        """
        self.attack_chains_path = Path(attack_chains_path)
        self.attack_chain_data = self._load_attack_chains()
    
    def _load_attack_chains(self) -> Dict:
        """Load attack chain patterns."""
        if not self.attack_chains_path.exists():
            return {'attack_chains': [], 'redundancy_patterns': []}
        
        with open(self.attack_chains_path, 'r') as f:
            return json.load(f)
    
    def detect_redundancy(self, alert1: Alert, alert2: Alert, 
                         time_window_seconds: int = 300) -> bool:
        """Detect if two alerts are redundant (same incident, different sources).
        
        Args:
            alert1: First alert
            alert2: Second alert
            time_window_seconds: Maximum time difference for redundancy
        
        Returns:
            True if alerts are redundant
        """
        # Same hostname
        if alert1.hostname != alert2.hostname:
            return False
        
        # Same or similar alert type
        if alert1.alert_type != alert2.alert_type:
            return False
        
        # Within time window
        time1 = datetime.fromisoformat(alert1.timestamp)
        time2 = datetime.fromisoformat(alert2.timestamp)
        time_diff = abs((time1 - time2).total_seconds())
        
        if time_diff > time_window_seconds:
            return False
        
        # Different sources (redundancy means multiple tools detected same thing)
        if alert1.alert_source == alert2.alert_source:
            return False
        
        return True
    
    def detect_attack_chain(self, alert1: Alert, alert2: Alert) -> Tuple[bool, float]:
        """Detect if two alerts form part of an attack chain.
        
        Args:
            alert1: Earlier alert
            alert2: Later alert
        
        Returns:
            Tuple of (is_chain, synergy_score)
        """
        # Check temporal ordering (alert1 should come before alert2)
        time1 = datetime.fromisoformat(alert1.timestamp)
        time2 = datetime.fromisoformat(alert2.timestamp)
        
        if time1 >= time2:
            return False, 0.0
        
        # Time difference should be reasonable (within 2 hours)
        time_diff_minutes = (time2 - time1).total_seconds() / 60
        if time_diff_minutes > 120:
            return False, 0.0
        
        # Check if alerts target same or related systems
        same_host = (alert1.hostname == alert2.hostname)
        
        # Check MITRE ATT&CK technique sequencing
        # Common attack progressions
        attack_progressions = {
            ('T1595', 'T1110'): -8,  # Recon -> Brute force
            ('T1595', 'T1046'): -6,  # Recon -> Port scan
            ('T1110', 'T1078'): -10, # Brute force -> Valid account
            ('T1110', 'T1068'): -9,  # Brute force -> Privilege escalation
            ('T1078', 'T1068'): -10, # Valid account -> Privilege escalation
            ('T1068', 'T1021'): -12, # Privilege escalation -> Lateral movement
            ('T1068', 'T1134'): -11, # Privilege escalation -> Token manipulation
            ('T1021', 'T1041'): -13, # Lateral movement -> Exfiltration
            ('T1021', 'T1486'): -14, # Lateral movement -> Ransomware
            ('T1134', 'T1021'): -12, # Token manipulation -> Lateral movement
            ('T1087', 'T1041'): -10, # Discovery -> Exfiltration
            ('T1059', 'T1486'): -13, # Execution -> Ransomware
        }
        
        technique_pair = (alert1.mitre_technique, alert2.mitre_technique)
        
        if technique_pair in attack_progressions:
            synergy = attack_progressions[technique_pair]
            # Boost synergy if same host
            if same_host:
                synergy *= 1.2
            return True, round(synergy, 2)
        
        # Check generic attack progression (earlier stage -> later stage)
        tactic_order = {
            'Reconnaissance': 1,
            'Initial Access': 2,
            'Execution': 3,
            'Persistence': 4,
            'Privilege Escalation': 5,
            'Defense Evasion': 6,
            'Credential Access': 7,
            'Discovery': 8,
            'Lateral Movement': 9,
            'Collection': 10,
            'Exfiltration': 11,
            'Impact': 12
        }
        
        # If different alert types in sequence on same host
        if same_host and alert1.alert_type != alert2.alert_type:
            # Generic synergy for temporal sequence on same host
            return True, -6.0
        
        return False, 0.0
    
    def compute_correlation(self, alert1: Alert, alert2: Alert) -> float:
        """Compute correlation score between two alerts.
        
        Positive values = redundancy (penalize selecting both)
        Negative values = synergy/attack chain (reward selecting both)
        
        Args:
            alert1: First alert
            alert2: Second alert
        
        Returns:
            Correlation score
        """
        # Check for redundancy first
        if self.detect_redundancy(alert1, alert2):
            # Positive correlation = penalty
            # Higher severity duplicates are more wasteful
            redundancy_score = 10 + (alert1.severity + alert2.severity) / 4
            return round(redundancy_score, 2)
        
        # Check for attack chain (consider temporal order)
        time1 = datetime.fromisoformat(alert1.timestamp)
        time2 = datetime.fromisoformat(alert2.timestamp)
        
        if time1 < time2:
            is_chain, synergy = self.detect_attack_chain(alert1, alert2)
        else:
            is_chain, synergy = self.detect_attack_chain(alert2, alert1)
        
        if is_chain:
            return synergy  # Negative value = reward
        
        # No correlation
        return 0.0
    
    def build_matrix(self, alerts: List[Alert]) -> np.ndarray:
        """Build correlation matrix for all alerts.
        
        Args:
            alerts: List of Alert objects
        
        Returns:
            N×N correlation matrix (symmetric)
        """
        n = len(alerts)
        correlation_matrix = np.zeros((n, n))
        
        for i in range(n):
            for j in range(i + 1, n):
                correlation = self.compute_correlation(alerts[i], alerts[j])
                correlation_matrix[i, j] = correlation
                correlation_matrix[j, i] = correlation  # Symmetric
        
        return correlation_matrix
    
    def export_matrix(self, matrix: np.ndarray, filename: str) -> None:
        """Export correlation matrix to CSV file.
        
        Args:
            matrix: Correlation matrix
            filename: Output CSV filename
        """
        output_path = Path(filename)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        np.savetxt(output_path, matrix, delimiter=',', fmt='%.2f')
        print(f"Exported correlation matrix ({matrix.shape[0]}×{matrix.shape[1]}) to {output_path}")
    
    def get_matrix_statistics(self, matrix: np.ndarray, alerts: List[Alert]) -> Dict:
        """Get statistics about the correlation matrix.
        
        Args:
            matrix: Correlation matrix
            alerts: Corresponding alerts
        
        Returns:
            Dictionary of statistics
        """
        # Get upper triangle (exclude diagonal)
        upper_triangle = matrix[np.triu_indices_from(matrix, k=1)]
        
        negative_correlations = upper_triangle[upper_triangle < 0]
        positive_correlations = upper_triangle[upper_triangle > 0]
        zero_correlations = upper_triangle[upper_triangle == 0]
        
        return {
            'matrix_size': matrix.shape,
            'total_pairs': len(upper_triangle),
            'attack_chains': len(negative_correlations),
            'redundant_pairs': len(positive_correlations),
            'uncorrelated_pairs': len(zero_correlations),
            'min_correlation': float(np.min(matrix)),
            'max_correlation': float(np.max(matrix)),
            'avg_synergy': float(np.mean(negative_correlations)) if len(negative_correlations) > 0 else 0.0,
            'avg_redundancy': float(np.mean(positive_correlations)) if len(positive_correlations) > 0 else 0.0,
            'density': float((len(negative_correlations) + len(positive_correlations)) / len(upper_triangle)),
        }
    
    def visualize_correlations(self, matrix: np.ndarray, alerts: List[Alert]) -> None:
        """Print a text-based visualization of strong correlations.
        
        Args:
            matrix: Correlation matrix
            alerts: Corresponding alerts
        """
        print("\n=== Strong Attack Chains (Synergy) ===")
        for i in range(len(alerts)):
            for j in range(i + 1, len(alerts)):
                if matrix[i, j] < -7:  # Strong negative correlation
                    print(f"  [{alerts[i].alert_id}] {alerts[i].alert_name} → "
                          f"[{alerts[j].alert_id}] {alerts[j].alert_name} "
                          f"(synergy: {matrix[i, j]:.1f})")
        
        print("\n=== Redundant Alert Pairs ===")
        for i in range(len(alerts)):
            for j in range(i + 1, len(alerts)):
                if matrix[i, j] > 8:  # Strong positive correlation
                    print(f"  [{alerts[i].alert_id}] {alerts[i].alert_name} ≈ "
                          f"[{alerts[j].alert_id}] {alerts[j].alert_name} "
                          f"(redundancy: +{matrix[i, j]:.1f})")
