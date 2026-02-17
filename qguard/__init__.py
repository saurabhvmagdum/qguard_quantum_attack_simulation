"""
Q-GUARD Alert Data Generator

Core module for generating synthetic SIEM/EDR security alerts
for quantum-enhanced SOC alert response optimization.
"""

__version__ = "1.0.0"
__author__ = "Q-GUARD Team"

from .core.alert_generator import AlertGenerator, Alert
from .core.risk_scorer import RiskScorer
from .core.correlation_analyzer import CorrelationAnalyzer
from .core.qubo_builder import QUBOBuilder

__all__ = [
    'AlertGenerator',
    'Alert',
    'RiskScorer',
    'CorrelationAnalyzer',
    'QUBOBuilder',
]
