import argparse
import yaml
import sys
from rich.console import Console
from rich.table import Table
from src.core import LogProcessor
from src.intel import IntelClient

console = Console()

def main():
    parser = argparse.ArgumentParser(description="Edge Vanguard Sentry CLI")
    parser.add_argument("--config", required=True, help="Path to config.yaml")
    parser.add_argument("--logs", required=True, help="Path to log file to analyze")
    args = parser.parse_args()

    try:
        with open(args.config, 'r') as f:
            config = yaml.safe_load(f)
    except Exception as e:
        console.print(f"[red]Error loading config: {e}[/red]")
        sys.exit(1)

    processor = LogProcessor(config)
    intel = IntelClient(config)
    
    table = Table(title="Edge Vanguard Detections")
    table.add_column("Severity", style="bold")
    table.add_column("Category")
    table.add_column("Source IP")
    table.add_column("Intel Score")
    table.add_column("Message")

    try:
        with open(args.logs, 'r') as f:
            for line in f:
                alert = processor.analyze_line(line)
                if alert:
                    intel_data = intel.check_ip(alert.source_ip)
                    color = "red" if alert.severity == "CRITICAL" else "yellow"
                    table.add_row(
                        f"[{color}]{alert.severity}[/{color}]",
                        alert.category,
                        alert.source_ip,
                        str(intel_data['score']),
                        alert.message
                    )
        console.print(table)
    except FileNotFoundError:
        console.print(f"[red]Log file not found: {args.logs}[/red]")

if __name__ == "__main__":
    main()