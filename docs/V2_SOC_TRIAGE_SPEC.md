# SecPulse v2 Triage & SOC Hub Architecture Spec

## What Was Added
1. **GitHub Actions Intel Aggregator (`scripts/build_intel_digest.py` + `.github/workflows/update-intel.yml`)**
   - Polls MSRC, CISA Alerts, BleepingComputer, The Hacker News, SANS ISC, Krebs, ZDI, CISA KEV (`forensicTriage`, `cwes`, `dueDate`), FIRST EPSS 24h deltas, and abuse.ch ThreatFox IOCs every 30 minutes.
   - Deduplicates by CVE ID (or title fingerprint for pre-CVE zero-days) and scores against the core MSP/security stack (`Windows/IIS`, `.NET/ASP.NET`, `M365/Entra/Exchange/SharePoint/Intune/Azure`, `Hyper-V/RDP/VPN/PowerShell`, `RMM/ScreenConnect`, `SentinelOne/CrowdStrike/Defender`, `Fortinet/Palo Alto/Cisco`).
   - Signs `ota/intel_digest.json` into `ota/kb_manifest.json` via SHA-256.

2. **On-Demand Git Polling & 15-Minute Critical Watch (`intel/IntelDigestEngine.kt`)**
   - `GitIntelPoller.pollGitNow()` pulls `ota/kb_manifest.json` + `ota/intel_digest.json` with `no-cache` headers and verifies SHA-256.
   - `CriticalWatchCoordinator` supports `CRITICAL_15M` (15-min polling during active zero-day waves), `NORMAL_60M`, and `MANUAL_ONLY`.
   - `TriageStateStore` tracks `NEW`, `TRACKING`, `PATCHED`, `NOT_APPLICABLE` and automatically re-opens `PATCHED` CVEs if `deltaFingerprint` changes (e.g., CISA flips `forensicTriage` to `Yes` or `machineKey` rotation guidance is added).
   - `MorningBriefGenerator` summarizes overnight stack emergencies, KEV deadlines within 72h, EPSS spikes, and muted non-stack noise.
   - `lookupArtifact(query)` provides bottom-up CVE, KB, CWE, and keyword lookup.

3. **Dynamic UI Themes (`ui/theme/SecPulseTheme.kt` & `ui/components/SecPulseUpdateComponents.kt`)**
   - `SecPulseDynamicTheme` supports `TACTICAL_DARK`, `TACTICAL_LIGHT`, `AUTO_HOLIDAY` (Dec Christmas, Oct Halloween, July 4th, New Year), individual holiday themes, and `RANDOM_SEED` procedural HSL palettes.

## Wiring Into MainActivity / Root Screen
- Wrap root content in `SecPulseDynamicTheme(preset = themePreset, randomSeed = randomSeed)`.
- Mount `SecPulseTopControlStrip(...)` and `MorningBriefCard(MorningBriefGenerator.build(digest))` at the top of the primary feed screen.
- Attach `ThemeSelectorSheet(...)` when `showThemeSheet == true`.

## Future Roadmap (Phase 3: Mobile SOC Hub)
- Import endpoint triage JSON exports (processes, scheduled tasks, services, WMI, autoruns, Defender/S1 alerts) into a local artifact analyzer screen.
- Cross-reference imported host artifacts directly against `kb_v1.json` playbooks and `recentIocs` from `intel_digest.json`.
