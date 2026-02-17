"""
Risk Scoring Engine

Computes individual alert risk scores based on severity, asset criticality,
and detection confidence for QUBO optimization.
"""

from typing import List, Dict
from .alert_generator import Alert
import json
from pathlib import Path


class RiskScorer:
    """Computes risk scores for security alerts."""
    
    def __init__(self, templates_path: str = "data/alert_templates.json"):
        """Initialize the risk scorer.
        
        Args:
            templates_path: Path to alert templates with criticality multipliers
        """
        self.templates_path = Path(templates_path)
        self.criticality_multipliers = self._load_criticality_multipliers()
    
    def _load_criticality_multipliers(self) -> Dict[str, float]:
        """Load asset criticality multipliers from templates."""
        if not self.templates_path.exists():
            # Default multipliers
            return {
                'critical': 3.0,
                'high': 2.0,
                'medium': 1.5,
                'low': 1.0
            }
        
        with open(self.templates_path, 'r') as f:
            templates = json.load(f)
        
        multipliers = {}
        for crit_level, config in templates.get('asset_criticality', {}).items():
            multipliers[crit_level] = config.get('multiplier', 1.0)
        
        return multipliers
    
    def compute_risk(self, alert: Alert) -> float:
        """Compute risk score for a single alert.
        
        Formula: risk_score = severity × asset_criticality × detection_confidence
        
        Args:
            alert: Alert object
        
        Returns:
            Risk score (higher = more critical)
        """
        criticality_multiplier = self.criticality_multipliers.get(
            alert.asset_criticality, 1.0
        )
        
        risk_score = (
            alert.severity * 
            criticality_multiplier * 
            alert.detection_confidence
        )
        
        return round(risk_score, 2)
    
    def compute_all_risks(self, alerts: List[Alert]) -> List[Alert]:
        """Compute risk scores for all alerts.
        
        Args:
            alerts: List of Alert objects
        
        Returns:
            Same list with risk_score field populated
        """
        for alert in alerts:
            alert.risk_score = self.compute_risk(alert)
        
        return alerts
    
    def get_risk_distribution(self, alerts: List[Alert]) -> Dict:
        """Get statistics on risk score distribution.
        
        Args:
            alerts: List of alerts with computed risk scores
        
        Returns:
            Dictionary with risk statistics
        """
        if not alerts:
            return {}
        
        risk_scores = [a.risk_score for a in alerts]
        
        return {
            'min_risk': min(risk_scores),
            'max_risk': max(risk_scores),
            'avg_risk': sum(risk_scores) / len(risk_scores),
            'total_risk': sum(risk_scores),
            'risk_ranges': {
                'very_low (0-5)': sum(1 for r in risk_scores if r < 5),
                'low (5-10)': sum(1 for r in risk_scores if 5 <= r < 10),
                'medium (10-20)': sum(1 for r in risk_scores if 10 <= r < 20),
                'high (20-30)': sum(1 for r in risk_scores if 20 <= r < 30),
                'very_high (30+)': sum(1 for r in risk_scores if r >= 30),
            }
        }
    
    def rank_alerts_by_risk(self, alerts: List[Alert]) -> List[Alert]:
        """Rank alerts by risk score (highest first).
        
        Args:
            alerts: List of alerts
        
        Returns:
            Sorted list of alerts
        """
        return sorted(alerts, key=lambda a: a.risk_score, reverse=True)
