# CLAUDE.md — SecPulse Tactical Threat Intelligence & EDR Triage App

Project status: the full application is implemented in this repository. Use this file as the architecture and constraint reference when extending it.

## 1. Overview
`com.grandpagimli.secpulse` — offline-first Android app (100% Kotlin + Jetpack Compose, Material 3). Ingests security RSS/Atom feeds plus CISA KEV, FIRST EPSS and GitHub PoC data, extracts CVEs/KBs/MITRE IDs/defanged IOCs locally, and matches each article to a relational knowledgebase (`intel_kb.db`) of EDR hunts (CrowdStrike CQL + RTR, SentinelOne S1QL, Defender KQL) and PowerShell verify/remediate scripts.

## 2. Build & toolchain constraints (verified against Android developer docs)
- Gradle wrapper/distribution **9.3.1**; AGP **9.1.1** (supports API 37; min Gradle 9.3.1).
- AGP 9 has built-in Kotlin. **Never apply `org.jetbrains.kotlin.android`.** Apply only `com.android.application`, `org.jetbrains.kotlin.plugin.compose`, `org.jetbrains.kotlin.plugin.serialization`, `com.google.devtools.ksp`.
- Kotlin / Compose compiler plugin **2.2.10** (same version); KSP **2.2.10-2.0.2** (matched pair; AGP upgrades older KSP to this).
- `compileSdk` is API **37.0** (`release(37) { minorApiLevel = 0 }`), not the integer `37`. Google no longer publishes `platforms;android-37`; hosted GitHub runners only have `platforms/android-37.0`, and `compileSdk = 37` fails looking for `android-37`. `targetSdk = 36`, `minSdk = 29`, Java 17 target, CI on JDK 21.
- Compose BOM **2026.09.00** (Material 3 only; icons via `material-icons-extended`).
- Room 2.8.1 (KSP), WorkManager 2.10.1, OkHttp 5.1.0, kotlinx-serialization-json 1.9.0, jsoup 1.18.3.
- Versions live in `gradle/libs.versions.toml`. When bumping Kotlin, bump KSP and the Compose plugin together.

## 3. Package map (`app/src/main/java/com/grandpagimli/secpulse`)
- `data/db` Room: articles, kev_entries, kb_playbooks, kb_edr_queries, kb_ioc_baselines, kb_triggers
- `data/remote` RssPullParser, ExploitRadarClient (KEV/EPSS/GitHub), KbOtaSyncClient (SHA-256 verified)
- `data/repository/ThreatIntelRepository` sync orchestration + 3-tier matching
- `domain` IntelAnalyzer, KnowledgebaseResolver, KbBundle (schema + validation), IncidentBrief
- `worker` IntelSyncWorker, SyncScheduler, notification channels (CRITICAL_INTEL high, GENERAL_FEED low/silent)
- `ui` feed / detail (4 tabs) / kb / settings; state-based navigation, no navigation-compose dependency

## 4. Domain rules
- Refang before extraction (`hxxp`→`http`, `[.]`/`(.)`→`.`, `[:]`→`:`, `[at]`→`@`).
- Maturity priority: ACTIVE_EXPLOITATION > PUBLIC_POC_AVAILABLE > HIGH_EXPLOIT_LIKELIHOOD (EPSS pct ≥ 0.90) > PATCH_REGRESSION_RISK > STANDARD_ADVISORY.
- Resolver: Tier 1 exact CVE trigger → Tier 2 PRODUCT_KEYWORD trigger on title+summary → Tier 3 behavioral fallback (only if 1–2 empty).
- KB bundle schema: see `domain/KbBundle.kt` and `assets/kb_seed_v1.json`. Playbook ids match `^PB-[A-Z0-9-]+$`; every playbook should carry all four platforms.

## 5. Verification before finishing any change
- No TODO stubs; every import and DAO query complete.
- `gradle testDebugUnitTest assembleDebug` must exit 0 (tests: IntelAnalyzer, KnowledgebaseResolver, KB seed schema, IncidentBrief).
- Hunt queries are starting points; keep false-positive tuning notes on every query.

## v2 Triage & UI Update
- See `docs/V2_SOC_TRIAGE_SPEC.md` for the GitHub Actions digest pipeline (`scripts/build_intel_digest.py`), `CriticalWatchCoordinator` (manual Git poll + 15m watch), `TriageStateStore`, `MorningBriefGenerator`, and `SecPulseDynamicTheme` wiring instructions.
