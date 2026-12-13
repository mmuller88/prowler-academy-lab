# Capstone: Cloudsmiths on Cyquins DEV

AWS account `951042686288`, Prowler provider `30d8b008-bb9d-4898-8981-af1590a4c56e`. Figures are from the full scan on 2026-12-13 unless a file says otherwise.

| Artifact | What it is |
| --- | --- |
| [report.md](report.md) | Posture and compliance report |
| [report.docx](report.docx) | Same report, Word export |
| [mutelist.yaml](mutelist.yaml) | Eight mute rules, uploaded to the tenant |
| [remediation-pr.md](remediation-pr.md) | AWS CLI fix, Terraform diff, Prowler tuning, with PASS evidence |
| [dashboard.html](dashboard.html) | Single-screen CISO view, built by [scripts/build_dashboard.py](scripts/build_dashboard.py) |
| [progress-tracker.md](progress-tracker.md) | Module scores and badge links |
| [prowler/config.yaml](prowler/config.yaml) | Unused-access-key threshold used in the tuning fix |
| [iac/](iac/) | Terraform before and after the public access block |
| [evidence/](evidence/) | Tool output behind the numbers |

The HDI application stacks were not changed and not deployed.
