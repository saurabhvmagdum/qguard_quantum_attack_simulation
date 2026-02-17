"""
Alert Data Generator

Generates synthetic SIEM/EDR security alerts with realistic patterns,
correlations, and constraints for SOC alert triage optimization.
"""

import json
import random
import yaml
from datetime import datetime, timedelta
from dataclasses import dataclass, asdict
from typing import List, Dict, Optional
from pathlib import Path
import ipaddress


@dataclass
class Alert:
    """Security alert data structure."""
    alert_id: str
    timestamp: str  # ISO format
    severity: int  # 1-10
    alert_type: str
    alert_name: str
    description: str
    hostname: str
    ip_address: str
    source_ip: Optional[str]
    asset_criticality: str  # critical, high, medium, low
    investigation_time: float  # hours
    detection_confidence: float  # 0.0-1.0
    mitre_technique: str
    alert_source: str  # SIEM, EDR, UEBA, NDR, DLP, Cloud
    risk_score: float = 0.0
    is_critical_system: bool = False
    requires_approval: bool = False
    
    def to_dict(self) -> Dict:
        """Convert alert to dictionary."""
        return asdict(self)


class AlertGenerator:
    """Generates synthetic security alerts."""
    
    def __init__(self, config_path: str = "config.yaml"):
        """Initialize the alert generator.
        
        Args:
            config_path: Path to configuration YAML file
        """
        self.config_path = Path(config_path)
        self.config = self._load_config()
        self.templates = self._load_templates()
        self.attack_chains = self._load_attack_chains()
        
        # Set random seed for reproducibility
        if 'random_seed' in self.config:
            random.seed(self.config['random_seed'])
        
        self.alert_counter = 0
        self.generated_alerts = []
        
    def _load_config(self) -> Dict:
        """Load configuration from YAML file."""
        if not self.config_path.exists():
            # Return default configuration
            return {
                'alert_generation': {
                    'num_alerts': 50,
                    'severity_distribution': {'low': 0.3, 'medium': 0.5, 'high': 0.2},
                    'redundancy_rate': 0.15,
                    'attack_chain_probability': 0.25,
                    'critical_system_ratio': 0.2,
                    'time_window_hours': 4,
                }
            }
        
        with open(self.config_path, 'r') as f:
            return yaml.safe_load(f)
    
    def _load_templates(self) -> Dict:
        """Load alert templates from JSON file."""
        templates_path = Path("data/alert_templates.json")
        if not templates_path.exists():
            raise FileNotFoundError(f"Alert templates not found at {templates_path}")
        
        with open(templates_path, 'r') as f:
            return json.load(f)
    
    def _load_attack_chains(self) -> Dict:
        """Load attack chain patterns from JSON file."""
        chains_path = Path("data/attack_chains.json")
        if not chains_path.exists():
            raise FileNotFoundError(f"Attack chains not found at {chains_path}")
        
        with open(chains_path, 'r') as f:
            return json.load(f)
    
    def _generate_hostname(self, criticality: str) -> str:
        """Generate realistic hostname based on criticality."""
        prefixes = self.config.get('alert_generation', {}).get('hostname_prefixes', [
            'WEB-SERVER', 'DB-PROD', 'APP-SERVER', 'WORKSTATION', 'DC', 
            'PAYMENT-SRV', 'DEV-SERVER', 'TEST-ENV'
        ])
        
        # Select prefix based on criticality
        if criticality == 'critical':
            prefix = random.choice(['DB-PROD', 'PAYMENT-SRV', 'DC'])
        elif criticality == 'high':
            prefix = random.choice(['WEB-SERVER', 'APP-SERVER', 'DC'])
        elif criticality == 'medium':
            prefix = random.choice(['WORKSTATION', 'DEV-SERVER', 'APP-SERVER'])
        else:
            prefix = random.choice(['TEST-ENV', 'WORKSTATION', 'DEV-SERVER'])
        
        number = random.randint(1, 99)
        return f"{prefix}-{number:02d}"
    
    def _generate_ip_address(self, is_internal: bool = True) -> str:
        """Generate random IP address."""
        if is_internal:
            # Generate private IP (10.0.0.0/8)
            return f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
        else:
            # Generate public IP (avoid private ranges)
            return f"{random.randint(1, 223)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
    
    def _select_criticality(self) -> str:
        """Select asset criticality based on distribution."""
        config = self.config.get('alert_generation', {})
        rand = random.random()
        
        critical_ratio = config.get('critical_system_ratio', 0.2)
        high_ratio = config.get('high_criticality_ratio', 0.3)
        medium_ratio = config.get('medium_criticality_ratio', 0.35)
        
        if rand < critical_ratio:
            return 'critical'
        elif rand < critical_ratio + high_ratio:
            return 'high'
        elif rand < critical_ratio + high_ratio + medium_ratio:
            return 'medium'
        else:
            return 'low'
    
    def _select_severity(self) -> int:
        """Select severity based on distribution."""
        distribution = self.config.get('alert_generation', {}).get('severity_distribution', {
            'low': 0.3, 'medium': 0.5, 'high': 0.2
        })
        
        rand = random.random()
        if rand < distribution.get('high', 0.2):
            return random.randint(8, 10)
        elif rand < distribution.get('high', 0.2) + distribution.get('medium', 0.5):
            return random.randint(4, 7)
        else:
            return random.randint(1, 3)
    
    def _generate_single_alert(self, alert_type: str, base_time: datetime, 
                              time_offset_minutes: int = 0) -> Alert:
        """Generate a single alert of specified type.
        
        Args:
            alert_type: Type of alert (e.g., 'malware_detection')
            base_time: Base timestamp
            time_offset_minutes: Minutes to offset from base time
        
        Returns:
            Alert object
        """
        self.alert_counter += 1
        
        # Get template
        type_config = self.templates['alert_types'][alert_type]
        template = random.choice(type_config['templates'])
        
        # Generate asset information
        criticality = self._select_criticality()
        hostname = self._generate_hostname(criticality)
        ip_address = self._generate_ip_address(is_internal=True)
        source_ip = self._generate_ip_address(is_internal=False) if random.random() > 0.5 else None
        
        # Calculate timestamp
        timestamp = base_time + timedelta(minutes=time_offset_minutes)
        
        # Get MITRE technique
        mitre_technique = random.choice(type_config['mitre_techniques'])
        
        # Check if requires approval (critical systems)
        requires_approval_prefixes = self.config.get('constraints', {}).get('requires_approval', [])
        requires_approval = any(hostname.startswith(prefix) for prefix in requires_approval_prefixes)
        
        # Format description with available variables
        description = template['description'].format(
            hostname=hostname,
            source_ip=source_ip or "unknown",
            source_hostname=self._generate_hostname('medium'),  # Generate for lateral movement
            destination_ip=self._generate_ip_address(False),
            username=f"user{random.randint(100, 999)}"
        )
        
        alert = Alert(
            alert_id=f"ALERT-{self.alert_counter:05d}",
            timestamp=timestamp.isoformat(),
            severity=template.get('severity', self._select_severity()),
            alert_type=alert_type,
            alert_name=template['name'],
            description=description,
            hostname=hostname,
            ip_address=ip_address,
            source_ip=source_ip,
            asset_criticality=criticality,
            investigation_time=template['investigation_time'],
            detection_confidence=template['confidence'],
            mitre_technique=mitre_technique,
            alert_source=type_config['source'],
            is_critical_system=(criticality == 'critical'),
            requires_approval=requires_approval
        )
        
        return alert
    
    def _generate_attack_chain(self, base_time: datetime) -> List[Alert]:
        """Generate a complete attack chain with multiple correlated alerts.
        
        Args:
            base_time: Starting timestamp for the attack chain
        
        Returns:
            List of correlated alerts forming an attack chain
        """
        # Select random attack chain
        chain = random.choice(self.attack_chains['attack_chains'])
        alerts = []
        
        # Use same hostname for entire chain (attack targeting same system)
        target_criticality = self._select_criticality()
        target_hostname = self._generate_hostname(target_criticality)
        
        for stage in chain['stages']:
            alert = self._generate_single_alert(
                alert_type=stage['alert_type'],
                base_time=base_time,
                time_offset_minutes=stage['time_offset_minutes']
            )
            # Override hostname to maintain chain consistency
            alert.hostname = target_hostname
            alerts.append(alert)
        
        return alerts
    
    def _generate_redundant_alerts(self, base_alert: Alert) -> List[Alert]:
        """Generate duplicate alerts (same incident, multiple detection sources).
        
        Args:
            base_alert: Original alert to duplicate
        
        Returns:
            List of redundant alerts
        """
        redundant = []
        
        # Generate 1-2 duplicate alerts from different sources
        num_duplicates = random.randint(1, 2)
        sources = ['SIEM', 'EDR', 'NDR', 'UEBA']
        
        # Remove base alert source if it exists
        if base_alert.alert_source in sources:
            sources.remove(base_alert.alert_source)
        
        for i in range(min(num_duplicates, len(sources))):
            self.alert_counter += 1
            duplicate = Alert(
                alert_id=f"ALERT-{self.alert_counter:05d}",
                timestamp=(datetime.fromisoformat(base_alert.timestamp) + 
                          timedelta(seconds=random.randint(-60, 60))).isoformat(),
                severity=base_alert.severity + random.randint(-1, 1),  # Slight variation
                alert_type=base_alert.alert_type,
                alert_name=base_alert.alert_name,
                description=base_alert.description,
                hostname=base_alert.hostname,
                ip_address=base_alert.ip_address,
                source_ip=base_alert.source_ip,
                asset_criticality=base_alert.asset_criticality,
                investigation_time=base_alert.investigation_time * random.uniform(0.8, 1.2),
                detection_confidence=base_alert.detection_confidence * random.uniform(0.9, 1.0),
                mitre_technique=base_alert.mitre_technique,
                alert_source=sources[i],
                is_critical_system=base_alert.is_critical_system,
                requires_approval=base_alert.requires_approval
            )
            redundant.append(duplicate)
        
        return redundant
    
    def generate_alerts(self, num_alerts: Optional[int] = None) -> List[Alert]:
        """Generate synthetic security alerts with realistic patterns.
        
        Args:
            num_alerts: Number of alerts to generate (uses config if not specified)
        
        Returns:
            List of Alert objects
        """
        if num_alerts is None:
            num_alerts = self.config.get('alert_generation', {}).get('num_alerts', 50)
        
        alerts = []
        base_time = datetime.now()
        time_window_hours = self.config.get('alert_generation', {}).get('time_window_hours', 4)
        
        # Calculate probabilities
        attack_chain_prob = self.config.get('alert_generation', {}).get('attack_chain_probability', 0.25)
        redundancy_rate = self.config.get('alert_generation', {}).get('redundancy_rate', 0.15)
        
        # Generate attack chains first
        num_chains = int(num_alerts * attack_chain_prob / 4)  # Assume 4 alerts per chain
        for _ in range(num_chains):
            chain_start_time = base_time + timedelta(minutes=random.randint(0, int(time_window_hours * 60)))
            chain_alerts = self._generate_attack_chain(chain_start_time)
            alerts.extend(chain_alerts)
        
        # Generate remaining standalone alerts
        alert_types = list(self.templates['alert_types'].keys())
        remaining = num_alerts - len(alerts)
        
        for _ in range(remaining):
            alert_type = random.choice(alert_types)
            time_offset = random.randint(0, int(time_window_hours * 60))
            alert = self._generate_single_alert(alert_type, base_time, time_offset)
            alerts.append(alert)
            
            # Add redundant alerts based on rate
            if random.random() < redundancy_rate:
                redundant = self._generate_redundant_alerts(alert)
                alerts.extend(redundant[:1])  # Add one duplicate
        
        # Trim to exact count
        alerts = alerts[:num_alerts]
        
        # Sort by timestamp
        alerts.sort(key=lambda a: a.timestamp)
        
        # Renumber alerts sequentially
        for i, alert in enumerate(alerts, 1):
            alert.alert_id = f"ALERT-{i:05d}"
        
        self.generated_alerts = alerts
        return alerts
    
    def export_csv(self, alerts: List[Alert], filename: str) -> None:
        """Export alerts to CSV file.
        
        Args:
            alerts: List of alerts to export
            filename: Output CSV filename
        """
        import csv
        
        output_path = Path(filename)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        with open(output_path, 'w', newline='', encoding='utf-8') as f:
            if not alerts:
                return
            
            fieldnames = list(alerts[0].to_dict().keys())
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            
            for alert in alerts:
                writer.writerow(alert.to_dict())
        
        print(f"Exported {len(alerts)} alerts to {output_path}")
    
    def export_json(self, alerts: List[Alert], filename: str) -> None:
        """Export alerts to JSON file.
        
        Args:
            alerts: List of alerts to export
            filename: Output JSON filename
        """
        output_path = Path(filename)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        alert_dicts = [alert.to_dict() for alert in alerts]
        
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(alert_dicts, f, indent=2, default=str)
        
        print(f"Exported {len(alerts)} alerts to {output_path}")
    
    def get_statistics(self, alerts: List[Alert]) -> Dict:
        """Get statistics about generated alerts.
        
        Args:
            alerts: List of alerts
        
        Returns:
            Dictionary of statistics
        """
        if not alerts:
            return {}
        
        return {
            'total_alerts': len(alerts),
            'severity_distribution': {
                'low (1-3)': sum(1 for a in alerts if a.severity <= 3),
                'medium (4-7)': sum(1 for a in alerts if 4 <= a.severity <= 7),
                'high (8-10)': sum(1 for a in alerts if a.severity >= 8),
            },
            'alert_type_distribution': {
                alert_type: sum(1 for a in alerts if a.alert_type == alert_type)
                for alert_type in set(a.alert_type for a in alerts)
            },
            'source_distribution': {
                source: sum(1 for a in alerts if a.alert_source == source)
                for source in set(a.alert_source for a in alerts)
            },
            'criticality_distribution': {
                crit: sum(1 for a in alerts if a.asset_criticality == crit)
                for crit in ['critical', 'high', 'medium', 'low']
            },
            'total_investigation_time': sum(a.investigation_time for a in alerts),
            'avg_investigation_time': sum(a.investigation_time for a in alerts) / len(alerts),
            'critical_systems': sum(1 for a in alerts if a.is_critical_system),
            'requires_approval': sum(1 for a in alerts if a.requires_approval),
        }
