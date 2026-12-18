# Open Security Center (OSC)
![OSC Dashboard](assets/dashboard.webp)
**Open-source global security intelligence center: monitor, assess, brief, escalate — in real time.**

[![CI](https://github.com/vigneshsai7/open-security-center/actions/workflows/ci.yml/badge.svg)](https://github.com/vigneshsai7/open-security-center/actions)
![Python](https://img.shields.io/badge/Python-3.10+-blue) ![License](https://img.shields.io/badge/License-MIT-green) ![Status](https://img.shields.io/badge/Status-Working-brightgreen)

**Live demo:** https://vigneshsai7.github.io/open-security-center/

## Why OSC
Built to mirror a Joint Security Intelligence Center (JSIC) workflow for corporate security teams:
**Collect -> Validate -> Assess Risk -> Brief Leadership -> Escalate -> Handover**

## Features (all working, no API key)
| Function | Implementation |
|---|---|
| Intelligence Research & Analysis | Multi-source OSINT ingestion, source validation, tactical + strategic briefs |
| Global Threat Monitoring | Live RSS: BBC World, Al Jazeera, CISA, USGS Earthquakes |
| Risk Assessment & Reporting | Risk = Severity x Impact x Confidence, region/category trends |
| Incident & Crisis Management | Crisis/travel alerts, escalation threshold, alert JSON for mass notification |
| Security Intelligence Operations | IOC extraction, MITRE ATT&CK mapping, situational dashboard, shift handover |

## Quick Start
```bash
git clone https://github.com/vigneshsai7/open-security-center.git
cd open-security-center
python -m src.osc --live                 # real-time brief -> reports/brief.md
python -m src.osc --live --watch 300     # refresh every 5 min
python -m src.osc --poc                  # run all POCs
python -m pytest -q                      # tests
```
Open `index.html` for the dashboard, or enable GitHub Pages.

## POCs
See [`poc/`](poc/) — 5 proof-of-concepts with sample output:
1. Live geopolitical monitoring 2. Cyber threat / IOC enrichment 3. Crisis (earthquake) alert
4. Travel-security alert 5. Tactical brief + shift handover

## Sample Intelligence Briefs
- [Geopolitical brief](docs/sample-brief-geopolitical.md)
- [Travel risk brief](docs/sample-brief-travel.md)

## Project Structure
```
src/osc.py        core engine (feeds, scoring, IOC, MITRE, briefs)
index.html        live dashboard (GitHub Pages)
data/             sample + live events
reports/          generated briefs / alerts / handover
poc/              proof-of-concepts
docs/             sample briefs, architecture
tests/            pytest suite
assets/           dashboard image
```

## Author
E. Vignesh Sai — [GitHub](https://github.com/vigneshsai7) · [LinkedIn](https://linkedin.com/in/vigneshsai) · [Portfolio](https://vigneshsai7.github.io/vigneshsai/index.html)

## License
MIT — see [LICENSE](LICENSE)
