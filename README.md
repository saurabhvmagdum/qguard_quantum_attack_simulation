# Q-GUARD: Quantum-Enhanced Security Operations Center Alert Response

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-Apache%202.0-green.svg)](LICENSE)

**Q-GUARD** (Quantum-Guided Unified Alert Response & Decision system) is a quantum-inspired optimization platform that solves the critical alert triage bottleneck in Security Operations Centers (SOCs).

## 🎯 Overview

Modern enterprise SOCs face an exponential growth in security alerts (10,000-50,000 per day), but can only investigate ~1% due to analyst capacity constraints. Q-GUARD formulates alert portfolio selection as a QUBO problem and solves it using QAOA on Fujitsu's 40-qubit quantum simulator.

**Key Features:**
- 🔒 Generates realistic synthetic SIEM/EDR security alerts
- 🧠 Identifies attack chains using MITRE ATT&CK framework
- 🔗 Detects redundant alerts (multi-tool duplicates)
- ⚖️ Computes risk scores with asset criticality
- 🎲 Builds QUBO matrices for quantum optimization
- 📊 Supports 40-60 alert datasets (40-60 qubits)

## 📦 Installation

```bash
# Clone repository
git clone <repository-url>
cd "Fujistu Quantum/Attacking Simulation"

# Install dependencies
pip install -r requirements.txt
```

## 🚀 Quick Start

### Generate Sample Alert Data

```python
from qguard.core.alert_generator import AlertGenerator
from qguard.core.risk_scorer import RiskScorer
from qguard.core.correlation_analyzer import CorrelationAnalyzer
from qguard.core.qubo_builder import QUBOBuilder

# Generate 50 security alerts
generator = AlertGenerator(config_path='config.yaml')
alerts = generator.generate_alerts(num_alerts=50)

# Compute risk scores
scorer = RiskScorer()
alerts = scorer.compute_all_risks(alerts)

# Build correlation matrix
correlator = CorrelationAnalyzer()
correlation_matrix = correlator.build_matrix(alerts)

# Build QUBO matrix
qubo_builder = QUBOBuilder()
qubo_matrix = qubo_builder.build_qubo(alerts, correlation_matrix)

# Export data
generator.export_csv(alerts, 'generated_data/alerts_50.csv')
qubo_builder.export_qubo(qubo_matrix, 'generated_data/qubo_50.csv')
```

### Run Complete Example

```bash
python examples/generate_sample_data.py
```

This generates:
- `alerts_50.csv` - Alert dataset
- `correlation_50.csv` - Correlation matrix
- `qubo_50.csv` - QUBO matrix ready for QAOA

## 📂 Project Structure

```
Attacking Simulation/
├── qguard/
│   ├── __init__.py
│   └── core/
│       ├── alert_generator.py       # Synthetic alert generation
│       ├── risk_scorer.py           # Risk score computation
│       ├── correlation_analyzer.py  # Attack chain & redundancy detection
│       └── qubo_builder.py          # QUBO matrix construction
├── data/
│   ├── alert_templates.json         # Alert type definitions
│   └── attack_chains.json           # MITRE ATT&CK attack patterns
├── examples/
│   └── generate_sample_data.py      # Usage example
├── generated_data/                  # Output directory
├── config.yaml                      # Configuration
├── requirements.txt                 # Dependencies
└── README.md
```

## 🔧 Configuration

Edit `config.yaml` to customize alert generation:

```yaml
alert_generation:
  num_alerts: 50                    # Number of alerts (40-60 for quantum)
  severity_distribution:
    low: 0.3                        # 30% low severity
    medium: 0.5                     # 50% medium
    high: 0.2                       # 20% high
  redundancy_rate: 0.15             # 15% duplicate alerts
  attack_chain_probability: 0.25    # 25% attack chain inclusion
  critical_system_ratio: 0.2        # 20% critical assets

constraints:
  analyst_budget_hours: 40          # SOC team capacity

qubo_parameters:
  lambda_budget: 0.1                # Budget constraint penalty
  lambda_critical: 500              # Critical system penalty
```

## 📊 Alert Types

Q-GUARD generates 8 realistic alert types:

| Alert Type | Source | MITRE ATT&CK | Investigation Time |
|------------|--------|--------------|-------------------|
| Malware Detection | EDR | T1204, T1059, T1486 | 2-6 hours |
| Brute Force | SIEM | T1110, T1078 | 0.5-2 hours |
| Port Scan | NDR | T1595, T1046 | 0.5-1 hour |
| Privilege Escalation | EDR | T1068, T1548, T1134 | 2-5 hours |
| Data Exfiltration | DLP | T1041, T1048, T1567 | 3-8 hours |
| Anomalous Behavior | UEBA | T1078, T1087, T1482 | 1-3 hours |
| Failed Logins | SIEM | T1110, T1078 | 0.5-1.5 hours |
| Lateral Movement | NDR | T1021, T1570, T1563 | 2-6 hours |

## 🎯 Attack Chain Patterns

Q-GUARD generates realistic multi-stage attacks:

### Ransomware Attack Chain
1. Port Scan (Reconnaissance) → T1595
2. Brute Force (Initial Access) → T1110
3. Privilege Escalation → T1068
4. Lateral Movement → T1021
5. Malware Deployment (Ransomware) → T1486

### Data Breach APT
1. Port Scan (Reconnaissance) → T1595
2. Compromised Credentials → T1078
3. Privilege Escalation → T1134
4. Lateral Movement → T1021
5. Data Exfiltration → T1041

## 📈 QUBO Formulation

**Objective:** Maximize risk reduction subject to constraints

```
minimize: Σᵢ Q_ii * x_i + Σᵢ<ⱼ Q_ij * x_i * x_j

where:
  x_i ∈ {0,1}  (select alert i for investigation)
  
  Diagonal terms (Q_ii):
    - Risk score (negative)
    - Budget penalty
    - Critical system penalty
  
  Off-diagonal terms (Q_ij):
    - Attack chain synergy (negative = reward)
    - Redundancy penalty (positive)
    - Budget coupling
```

## 🔬 Example Output

```
=== Alert Statistics ===
Generated 50 alerts
  Severity Distribution: {'low (1-3)': 15, 'medium (4-7)': 25, 'high (8-10)': 10}
  Total Investigation Time: 127.5 hours
  Critical Systems: 10
  Attack Chains Detected: 12
  Redundant Pairs: 7

=== QUBO Matrix Summary ===
Size: 50×50
Non-zero elements: 1,387 (55.5% density)
Value range: [-45.23, 502.14]
```

## 🛠️ Next Steps

1. **Classical Baselines**: Implement greedy, simulated annealing solvers
2. **QAOA Implementation**: Integrate with Qiskit for local testing
3. **Fujitsu Integration**: Deploy on 40-qubit simulator
4. **Benchmarking**: Compare quantum vs classical solutions

## 📚 References

- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- Farhi et al., "A Quantum Approximate Optimization Algorithm" (2014)
- Glover et al., "Quantum Bridge Analytics I: A Tutorial on Formulating QUBO Models" (2019)

## 📄 License

Apache 2.0 License

## 👥 Authors

Q-GUARD Team - PCCOE / equals2labs

---

**For full project details, see:** `Q-GUARD-Proposal.md`
