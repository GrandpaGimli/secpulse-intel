# SecPulse — Tactical Threat Intel & EDR Triage (Android)

Offline-first Kotlin + Jetpack Compose app: ingests security RSS/Atom feeds, enriches with CISA KEV, FIRST EPSS and GitHub PoC radar, extracts CVEs/KBs/IOCs locally and maps every article to ready-to-paste hunts for CrowdStrike (CQL + RTR), SentinelOne (S1QL), Defender (KQL) plus PowerShell verify/remediate scripts.

## First-time setup
1. Create the GitHub repo `secpulse-intel` and push this folder.
2. The Gradle wrapper scripts are in the repo. `gradle/wrapper/gradle-wrapper.jar` is stored as `gradle-wrapper.jar.b64` (binary uploads get mangled). CI decodes it before `./gradlew`. For a local build: `base64 -d gradle/wrapper/gradle-wrapper.jar.b64 > gradle/wrapper/gradle-wrapper.jar`. `compileSdk` is API 37.0 (`platforms/android-37.0`), which is what GitHub-hosted runners actually install.
3. **Stable signing for Obtainium** (otherwise each CI build has a new random debug key and updates will not install):
   ```
   keytool -genkeypair -v -keystore secpulse.jks -alias secpulse -keyalg RSA -keysize 2048 -validity 10000
   base64 -w0 secpulse.jks     # paste into the KEYSTORE_BASE64 secret
   ```
   Add repo secrets `KEYSTORE_BASE64`, `KEYSTORE_PASSWORD`, `KEY_ALIAS` (= `secpulse`), `KEY_PASSWORD`. Keep the .jks backed up; losing it means reinstalling the app.
4. Release: `git tag v0.1.0 && git push origin v0.1.0` → Actions builds, tests and attaches `SecPulse-debug.apk` to the release. Add the repo URL to Obtainium.

## Optional: OTA knowledgebase updates
Host `ota/kb_manifest.json` (`{"version":2,"url":"https://raw.githubusercontent.com/.../kb_v2.json","sha256":"<sha256 of kb_v2.json>"}`) and a bundle with the same schema as `app/src/main/assets/kb_seed_v1.json`. The app verifies SHA-256 and schema before importing; invalid bundles are rejected.

## Notes
- GitHub PoC search is unauthenticated (~10 requests/min); results are cached per article for 1 hour.
- Feeds are user-editable in the Watchlist tab (https only).
- Hunt queries are starting points: validate and tune in your environment before using for response actions.
