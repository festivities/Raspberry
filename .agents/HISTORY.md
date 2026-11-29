# Raspberry — History (HISTORY.md)

## 2026-11-22 — Android emulator startup fix delivered (WSA Garden user-verified)

- Accepted the 2026-11-22 Android emulator startup handoff and completed the WSA compatibility fixes:
  - Implemented `native/resume_guard.{h,c}` + `native/resume_guard_test.c` and `TestReauthNativeResumeGuardsMatchTables`, replacing host-`PROT_EXEC` `rb_game_in_rx` with read-only executable-source validation (`PT_LOAD PF_R|PF_X`, file-backed bounds, file-offset binding, full `PROT_READ && !PROT_WRITE` map span, full pinned resume bytes). Both resume stubs passed on WSA (`resume-map source-nx bits=64 prot=1`).
  - Follow-up WSA diagnostics (`20261122113100.log` → `20261122123023.log`) confirmed vtable slots `idx=0..7`, all 3 `.bss` slots, and all 4 GOT slots match strictly on WSA, while only `idx=8` (`VT_LOGIN_DTOR_D0`, `0x395cac8`) holds an Intel Houdini `[anon:Mem_0x10000001]` (`r-xp`, `prot=5`) pointer even though `dlsym("_ZN12NaLoginLayerD0Ev")` matches `base + 0x1ca8c70`.
  - Updated `rb_validate_relro_slot` and `rb_reauth_install` to leave only `VT_LOGIN_DTOR_D0` untouched when it holds an external mapped `R-X` pointer, tracking patched slots (`g_vt_patched[]`) for clean rollback while preserving strict checks on all other slots and native `D0` hooking.
  - Combined with the earlier `dexpatch` DEX035 preservation fix, user verified `wsa-fix-a` (`4493cd77…`) completes Discord sign-in (`raspberry://auth`) and reaches live Garden on WSA with gameplay working.
  - All host, race, both-ABI NDK, Java, dexpatch, and repo-hygiene gates passed; committed and pushed at the user's request with a zero-context handoff in PLAN.

## 2026-11-22 — Android emulator investigation stopped for immediate handoff

- User reports MuMu/BlueStacks/LDPlayer/WSA exits; supplied logs locate WSA's own `reauth rx` fail-closed startup path rather than an observed protection callback or fatal native fault.
- Source/package review found matching native tables/constants and a separate unintended classes3 DEX035→040 upgrade. The DEX writer now preserves the stock format, with synthetic and real-baseline semantic/checksum checks passing.
- Logging-only native diagnostics were built into a private same-signer deterministic APK pair. User's new diagnostic log reports ARM64 `prot=1` at the first resume check: executable ELF range accepted, actual source page read-only/non-executable. A guarded compatibility correction has not been implemented or accepted.
- Raspberry AVD was temporarily reserved, then released; main took over RE and device work at the user's request. Read-only AVD preflight found a different installed signer, launcher/Home and no game PID. No install, force-stop, launch, input, data clearing, credential read or permission change occurred.
- User requests immediate zero-context handoff and **no commit/push**. Newest PLAN handoff holds exact uncommitted files, tests, private APK/log/key/helper paths, observed failure, AVD signer mismatch and next steps. All agents/captures/device tasks stopped; final IDA inventory empty.

Dated evidence, superseded snapshots, investigations and old handoff pairs, kept verbatim. This file never overrides [AGENTS.md](AGENTS.md), [PLAN.md](PLAN.md) or [CONTRACT.md](CONTRACT.md). Newest section last. Move an INITIATED/ACCEPTED pair here from PLAN once it is accepted and superseded.

## 2026-11-21 — Windows Android intake and host portability correction

- Accepted `508e23a` on Windows, read Cherry's server contract read-only and resumed Android reset/re-auth research. No Android code/table/payload change or deployment; no account/UI action.
- Private Java/native reports establish the startup-only gate and retained native guest-UUID cache. Concrete guest-reentry and reset-dispatch follow-ups were stopped at the user's handoff request, not accepted as implementations.
- Baseline Windows gate found CRLF checkout noise and Unix-only IPA output-permission assumptions. Scoped LF normalization made no content diff. Main-reviewed native Windows owner-only ACL creation/verification and identity-checked publication fix passes the full Windows gate and all eight uncached race-test packages. Android core/D8/DEX/both-ABI baseline checks pass; Darwin tests cross-compile only.
- Read-only AVD checks confirmed Raspberry, screen size and installed package; other preflight fields were incomplete. Tester stopped on a shell refusal, with no workaround or device change.
- User requests immediate agent switch, context preparation and **no commit/push**. Newest PLAN handoff owns exact file inventory, private report pointers, resource stop/closure status and remaining work.

## 2026-11-21 — iOS re-auth continuation outcome

- Accepted the `eee31aa` handoff and completed iOS re-auth runtime/packager integration. Runtime review corrected duplicate cleanup, stale queued entries, transient-error classification and consent-ready 404 sequencing.
- The first device build reached Garden but crashed on user-confirmed Logout. A new private crash report and native review established incorrect resolver return-state preservation. The corrected package differs in exactly ten main-executable bytes across five save/restore pairs, with unchanged own dylib.
- Semantic emitted-instruction and state-model tests reject the failed words; a separate bounded model reproduces a plausible return/re-entry route to the null-object crash, not an observed production stack snapshot.
- Corrected in-place recovery displayed Discord sign-in, preserved data and produced no new crash. Main inspected that screenshot. The user then confirmed fresh Discord sign-in returns to Garden and Logout returns to the Discord prompt.
- Delete Avatar was explicitly left unverified; user plans the next manual check. Android equivalent work is next on Windows, superseding the former iOS-only priority. No Android changes/device tests, Cherry operations, credential reads or archive mutations in this slice.

## 2026-11-09 — repository created

- The user created `festivities/Raspberry` (public, MIT, "Patch LINE PLAY for use with Cherry") and asked the Cherry session to prepare this context. The Cherry session wrote `.gitignore` and `.agents/` (AGENTS, PLAN, CONTRACT, HISTORY) and left the first handoff in PLAN. No code exists.
- Facts first recorded that day (read-only, no device): the input APK's SHA-256 and structure (zip listing + `aapt2 dump`), the manifest's Application class `LineplayApplication` and launcher `LinePlay`, the absence of a `networkSecurityConfig`, the presence of `androidx.browser`; the plain-HTTP use of port 80 by the stock client and the lab-proven redirect set (Cherry's DNS sink suffixes), from a sweep of 360 Cherry lab logs.

## 2026-11-09 → 2026-11-10 — initial Raspberry handoff

The original handoff introduction and snapshot follow verbatim. Its task list and design remain in PLAN; the acceptance below supersedes stale setup facts.

### HANDOFF INITIATED — 2026-11-09 ~01:30 host time (Cherry session → new Raspberry session with no context)

You are the receiving agent with **zero context**. The user branched the work into two Claude Code sessions: you (the client patcher) and a **Cherry session** (the server, `D:\Dev\projects\Cherry`). Read, in this order:

1. All of [AGENTS.md](AGENTS.md), above all "Policies" (public repo hygiene, **never commit anything derived from the APK**, **preserve `D:\Dev\projects\Cherry\.opencode\line-play-artifacts` no matter what**, endpoint-agnostic, minimal modification, Discord-only), "Two sessions", "Tooling rules" (IDA: per-job copies of the PRISTINE database only), "Lab", "Client facts".
2. [CONTRACT.md](CONTRACT.md), then Cherry's `D:\Dev\projects\Cherry\.agents\CONTRACT.md` (the server half; read-only for you).
3. This block, "Design" and "Roadmap".
4. From Cherry's `.agents\AGENTS.md`: "Baseline", "Policies" (skim), "Architecture" (Protocol stacks, Key symbols, Auth), "Known client-inherent limits". **The Read tool refuses large reads: read files in chunks of 70–150 lines; some lines are very long, so Grep them or read them alone.** Do not edit Cherry's `JICAMA.md` or anything else in that repo.

**Focus (user, 2026-11-09):** "Handoff focuses on remaining open tasks." Everything here is open; there is no half-built feature. The order below is the order to work in. Ask the user only what is listed in task 1.

**State snapshot (2026-11-09 ~01:25, each line observed at that time):**
- **Repo:** `main` at `001a148` ("Initial commit": the MIT `LICENSE` only) plus the handoff commit that adds `.gitignore` and `.agents/`. Remote `git@github.com:festivities/Raspberry.git` (public, description "Patch LINE PLAY for use with Cherry"). No code exists.
- **Toolchain:** see AGENTS "Tooling rules". Present: JDK 25, Android SDK build-tools 36.0.0 (aapt2, zipalign, apksigner, d8), platform android-37.0, adb, emulator, Go 1.27.1, mingw gcc. **Missing: Android NDK, cmdline-tools, apktool, smali/baksmali, jadx CLI.**
- **Devices:** `emulator-5554` = AVD Cherry and `emulator-5556` = AVD Jerry belong to the Cherry session (do not touch). **No AVD for you exists yet.**
- **Lab Cherry instance** (the Cherry session's): PID 43976, built from `17f305b`, accepts guest logins, reachable from an emulator at `10.0.2.2` on 443/80/10123/10000.
- **Input APK:** present and verified, SHA-256 `aa6495a0…45d1` (AGENTS "Baseline"). Cherry's pristine IDA database exists (never open it; copy per job).
- **Decisions already made by the user (2026-11-09):** a separate repo for the patcher (this one); the APK must connect to ANY custom endpoint (build-time parameter, never hard-coded); only Discord sign-in, with no passwords stored anywhere; certificates may be patched if the in-game browser needs it; minimal modification; security is a requirement; "go with what you recommend" for the endpoint mechanism, which is the resolver/connect hook in "Design" (host-string rewriting is the fallback). The production endpoint's values are private to the user and the Cherry session; you never need them (the operator passes them to the patcher).

### HANDOFF ACCEPTED — 2026-11-10 (OpenCode Raspberry session)

- Read all four Raspberry `.agents/` files, Cherry's server CONTRACT, and the requested Cherry baseline, policy, tooling, architecture/auth and client-limit context. Contract remains draft 0; no protocol changes or new client-runtime claims.
- User clarified **OpenCode**, supplied Raspberry's local APK path, and authorized autonomous commits and pushes of verified work. Both artifact archives remain read-only.
- User also prohibited global Python package installs: create a git-ignored `.venv` with `python -m venv .venv` before installing any needed Python dependencies. No packages or venv were installed in this context-only session.
- [V] Read-only worker verification: the supplied APK is 63,962,807 bytes with SHA-256 `aa6495a0430beef0c9a719a1f09fe836ff1c82a0f4f96235d47fffda070b45d1`, matching the baseline.
- [V] `adb devices -l` showed only `emulator-5554`; `emu avd name` identified it as **Raspberry**. Cherry/Jerry were not attached. Serials are not ownership: reverify AVD identity before each device test. No UI, installation, wipe or device write occurred.
- [V] `Get-Process -Name cherry` found no process. The old PID/listener snapshot is not current; no service was started, stopped or reconfigured.
- [V] Go 1.27.1, gcc 16.1.0, Temurin JDK 25.0.3, SDK build-tools 36.0.0 and aapt2 2.20-13193326 are present. `JAVA_HOME` still incorrectly includes `bin`. No SDK NDK/cmdline-tools directories or `%LOCALAPPDATA%\Raspberry` tool installation exist. No disk-wide tool search or individual zipalign/apksigner/d8 recheck was done; previous missing-tool claims otherwise remain unverified snapshots.
- Repo began at `168d30a` on `main`, with existing untracked `.claude/`, `AGENTS.md`, `CLAUDE.md` and `scripts/`. Leave these untouched and unstaged. This change updates context only; implementation, tool installation and APK/device acceptance are not started. Next work is R0 toolchain/repo gate, then S1 static spike.

## 2026-11-10 — implementation checkpoint

- Toolchain installation, repository foundation, isolated stub, native routing library, Java sign-in helper, DEX insertion tool, and signing/repack libraries were implemented and reviewed. The public conclusions are in `docs/build.md`, `docs/patches.md`, and `docs/security.md`.
- [V] The baseline copy matches the locked hash. Real repack outputs were byte-identical and preserved every retained compressed payload. Real signing outputs were byte-identical. A re-signed baseline package installed and launched on AVD Raspberry. Main visually confirmed the resulting phone-permission screen; no account action was taken.
- [V] The first launch showed language selection and permission dialogs, not a re-signing compatibility dialog. That observation covers only the unmodified re-signed baseline. It is not acceptance of the later compatibility, routing, web, or sign-in changes.
- Private analysis notes, generated packages, logs, and development keys remain outside Git. The next session starts from the continuation handoff in PLAN, not from this historical snapshot.

## 2026-11-10 — continuation handoff (outgoing snapshot, verbatim)

### HANDOFF INITIATED — 2026-11-10 (OpenCode continuation)

You are receiving an implementation in progress, not a finished release. Read AGENTS, CONTRACT, HISTORY, docs/build.md, docs/patches.md, and docs/security.md before editing. Raspberry is a compatibility patcher for a player's own discontinued game client and the player's own community server. Continue only the unfinished integration and acceptance work below. Do not generalize the client changes, inspect unrelated private data, or use instrumentation tools in acceptance runs.

**Current lab**

- AVD name `Raspberry` was verified at `emulator-5554`; the screen is 1290×2796. Reverify identity before every device action. Cherry and Jerry AVDs are off limits.
- No `cherry` process was running. Do not start or reconfigure Cherry services or data. Isolated work uses `tools/stub` on loopback ports chosen at runtime.
- The baseline APK copy matches the locked size and SHA-256. Both APK archives remain read-only.
- A re-signed baseline copy, with no compatibility, routing, or sign-in changes, installed and launched successfully. The first screens were language selection, a notification permission dialog, and a phone-call permission dialog. The tester stopped there and did not answer the phone dialog. Main visually confirmed that screen. Continue with **Don't allow** only if the next test needs to proceed; do not grant phone access.
- The private development key and password file already exist under `%LOCALAPPDATA%\Raspberry\keys\`. Do not print, commit, replace, or weaken them.

**Verified**

- Go foundation, descriptor validation, deterministic repack, owner-only signing, loopback stub, native routing library, Java sign-in helper, and DEX insertion tool are implemented in the working tree.
- Real-input repack preserved every retained compressed payload and produced byte-identical outputs. Real signing produced byte-identical signed outputs. The re-signed baseline installed and launched.
- The reserved routing address `198.18.0.1` must be rejected as an operator endpoint by every validator.

**Not yet accepted**

- Review fixes for the DEX insertion tool, Android certificate validation, and native startup ordering may still be running. Rerun their focused tests and review the diffs before trusting them.
- No combined package has yet been built, installed, or exercised. Do not describe routing, sign-in, web compatibility, or re-signing compatibility as device-accepted.
- The unified `patch` command and public usage document are not finished.
- Cherry has not yet provided the requested configurable isolated peer. Full Garden acceptance waits for that peer or an explicit user decision to use the lab instance.

**Next step:** finish and review the three pending fixes, run the full gate, then build one private combined package and test it on AVD Raspberry. Keep all generated packages, logs, keys, and analysis files outside Git.

## 2026-11-10 — resumed integration and first combined smoke

- The subagent quota interruption was resolved by the user. The interrupted CLI/auth/DEX work was finished, main-reviewed, and host-gated. Signing no longer falls back to replacement-capable Windows rename; unsupported hard-link filesystems fail closed. CLI safety tests use synthetic repository markers, including the repository-root and symlink cases.
- [V host] Go/native gate, Android core tests, both-ABI native builds, DEX self-test and `go test -race ./...` passed. The real DEX comparison verifies 8,438 classes, 56,288 untouched methods and 14 full expected edits, including range/wide/payload/register/exception operands. A Turkish-locale hostname regression failed before the `Locale.ROOT` fix and passed afterward.
- [V packaging] Two pairs of private combined builds (before and after the locale fix) produced byte-identical signed reruns. Each comparison found the intended three replacements/four additions, both one-byte compatibility edits, no development pin and unchanged retained compressed payloads. Obsolete upstream signing metadata, including `stamp-cert-sha256`, is removed; package/version/manifest/resources remain unchanged.
- [V device, first combined build only] Raspberry was reverified at `emulator-5554`, 1290×2796. Same-signer replacement installation succeeded. Main spot-checked the Discord overlay: an existing stock UUID without the Discord marker did not authorize native startup. The app stayed alive; no ART verification/linkage/fatal exception was found in the captured window. The stub saw no new auth/game HTTP request during this pre-auth test.
- [V device] Discord opened Chrome, whose first-run was completed without an account. Chrome rejected the self-signed stub with `NET::ERR_CERT_AUTHORITY_INVALID`; no warning bypass or trust-store change occurred. By the time the tester returned, the attempt was already failed. Retry then reopened the browser, which is expected for a failed attempt; that run did **not** establish cancellation of a live attempt. Main spot-checked the before/after screenshots rather than treating this as a confirmed defect.
- Exit/relaunch, the locale-fixed package and the explicitly synthetic rooted post-auth routing fixture were not reached in the first run. A subsequent tester was cancelled when the user changed agent models; a fresh tester was delegated recovery/state checks before continuing. No full OAuth/game/web/four-transport or no-DNS-leak acceptance follows from the pre-auth smoke.

### Follow-up smoke and hardening

- [V device] The live-cancellation display fix passed twice, including a refresh in a later minute, re-entering the browser from Discord, disabled Retry after cancellation, and Exit/relaunch with no authorization marker. Main spot-checked the cancellation and relaunch screenshots.
- Stored authorization was subsequently bound to the configured canonical HTTPS origin, and fresh SSO now discards only the previous `files/avcookie.na` credential. The new exact-file helper passed host tests for missing/file/directory cases and preservation of an unrelated sibling. Callback reads now recheck cancellation/expiry between reads; an in-flight read keeps the existing five-second timeout.
- [V packaging/device startup] The resulting endpoint-bound combined pair was again byte-identical, and the final package installed and displayed the initial gate. A wrong-origin fixture run was **inconclusive** because the tester stopped on an empty foreground-activity filter without taking a screenshot; this was not evidence of a crash or a passed origin guard. Preferences were restored to the backup hash with owner/mode/SELinux metadata preserved. Main independently confirmed the restored initial gate and an empty crash buffer. A fresh screenshot/log-based wrong-origin and matched-origin routing test is in progress.
- The inline Python refusal was a shell-scanner `dynamic-execution` analysis error on an arithmetic probe, not a denied device mutation. A static, inspectable stdlib fixture script was reviewed and self-tested; it writes only new private fixture files and changes no device state itself. Real device mutations still require the normal permission flow, secure staging and exact restoration.

## 2026-11-10 — stop for handoff

- The user stopped all implementation and device work and asked for a context handoff. The in-progress routing sentence above is historical: the rerun did not apply either fixture. Live preferences were left unchanged, the app was force-stopped, and no capture was running. The owned stub was not stopped.
- The user set Raspberry's emulator console port permanently to 5559. The startup script now passes `-port 5559`. The process verified earlier that day remained `emulator-5554` and was not restarted.
- The self-sufficient snapshot is PLAN's HANDOFF INITIATED block. `24fbf88` was already pushed before this handoff commit.

## 2026-11-12 — accepted November 10 handoff and continuation evidence

### HANDOFF INITIATED — 2026-11-10 (user requested stop)

You are the receiving agent with no context. Read, in order: all of [AGENTS.md](AGENTS.md), this file, [CONTRACT.md](CONTRACT.md), then Cherry's server contract (read-only), then `docs/build.md`, `docs/patches.md`, `docs/security.md` and `docs/usage.md`. HISTORY is dated evidence and does not override this block. Do not edit Cherry's repo, archives, services, data or AVDs.

**Stopped.** The user stopped all implementation and device work for this handoff. No tester is running. The app `jp.naver.lineplay.android` was left force-stopped. No preference fixture is applied and no emulator capture was left running. The owned stub was not stopped; reverify it before use and do not assume its old PID is alive.

**Repo.** `main` includes pushed `24fbf88` (`feat: integrate deterministic APK patching`). This handoff commit pins the emulator console port and records this snapshot. Legacy `.claude/`, root `AGENTS.md` and root `CLAUDE.md` stay untouched.

**Lab port (user, 2026-11-10).** Raspberry's emulator console port is permanently **5559**. `scripts/start-emulator-raspberry.bat` starts it with `-port 5559`, `-gpu swiftshader_indirect -no-snapshot-load`, and no DNS sink. After a start from that script, the adb serial is `emulator-5559`. The process verified earlier this session was still `emulator-5554` = AVD Raspberry, Android 17/API 37, x86_64 + arm64-v8a, **1290×2796**, because it was started before the pin. Do not restart or kill it just to change ports. Before every device action, `adb devices -l` then `adb -s <serial> emu avd name` must print `Raspberry`. Cherry and Jerry are off-limits even if a serial matches an old note. Do not grant the phone permission.

**Verified, not a finished release.**

- [V host] Before `24fbf88`: Go/native gate, Android core tests, DEX self-test, both-ABI native builds and `go test -race ./...` passed. `raspberry patch` and `keygen` are implemented. Signing fails closed if hard-link publication cannot be used. Stored authorization requires the Discord marker, a valid UUID and `raspberry.discord.origin` equal to `https://` plus the descriptor's canonical HTTPS authority (omit port 443). Fresh SSO clears only `files/avcookie.na` before saving the new authorization; same-origin relaunch keeps it. Callback reads recheck the attempt before each read; one in-flight read may still use its existing 5-second timeout.
- [V packaging] Private combined signed reruns were byte-identical: exactly 3 replacements and 4 additions, one byte per native compatibility edit, no development pin, retained compressed payloads unchanged. The latest pair is `combined-327a93ebc60f424ebe9143f5db0e25fb`, named by `combined-latest-private.json`, under `%TEMP%\opencode\raspberry\continuation-20261110\`. Not in Git.
- [V device] Same-signer install on Raspberry. The Discord gate appears even when a stock UUID exists without our marker. Chrome rejects the self-signed stub with `NET::ERR_CERT_AUTHORITY_INVALID`; no bypass. Live cancellation stays on "Cancelled. Tap Discord to try again." with Retry disabled, including a later refresh; a new Discord tap clears it. Exit/relaunch returns to the initial gate and the marker stays absent. Main spot-checked those screenshots. The endpoint-bound package also installed and showed the initial gate.

**Not accepted.** Wrong-origin rejection and matched-origin native routing were not completed. The first wrong-origin run stopped on an empty activity filter without a screenshot; that is not a crash and not a pass. Preferences were restored to the backup hash, owner/group `10236:10236`, mode `660`, and the recorded SELinux label. The rerun was stopped before either fixture was applied; live preferences were not changed. No Garden, real Discord OAuth2 exchange, WebView, session, gateway or DNS-leak acceptance exists. Discord OAuth means OAuth2 SSO mediated by Cherry: browser sign-in, PKCE and state, a short-lived ticket, then `uniqueCode`. No Discord password or client secret is stored in the APK. Guest auto-entry is only the private static candidate `guest-entry-spec.md`; do not implement it until a real peer shows the scene. Native curl TLS verification remains disabled by the stock client.

**Private scratch.** `%TEMP%\opencode\raspberry\continuation-20261110\` holds the APKs, stub config/logs, evidence screenshots and `prepare-routing-fixture.py`. That script was reviewed and its `--selftest` passed. Invoke it as a file; never `python -c` (the shell scanner rejects inline dynamic execution). Keys stay in `%LOCALAPPDATA%\Raspberry\keys\`. None of this belongs in Git.

**Next, in order.**

1. Reverify the AVD by name. Do not restart Raspberry only to move it to port 5559.
2. Reverify the Raspberry stub, or restart only that stub. Never start or reconfigure Cherry.
3. Finish the synthetic rooted routing check in `routing-device-brief.md`: a wrong origin must stay on the Discord gate; the matched origin may reach native startup. Screenshot every result, even if `dumpsys` is empty. Restore the original preferences afterward. This is not OAuth acceptance.
4. Full login, Garden, WebView and four-transport acceptance waits for Cherry's configurable isolated peer and a browser-trusted certificate. Do not bypass a TLS warning or use the lab instance unless the user explicitly says so.

The earlier same-day quota interruption, red gate and partial-edit notes are historical and are in HISTORY. They are finished, not the current tree.

### HANDOFF ACCEPTED — 2026-11-12 (OpenCode Raspberry session)

- Loaded all four Raspberry context files, the server contract and the build/patch/security/usage docs. Started from clean `main` at `ec03477`; the 2026-11-10 snapshot above is historical, not current lab identity.
- User supplied the decrypted iOS 10.1.0 IPA in Raspberry's read-only archive and expanded scope to iOS compatibility assessment, starting with an evidence-based AirArmor comparison. The Android CLI remains APK-only; do not claim IPA support from a static assessment.
- Cherry's refactor is still active in a separate **Claude Code** session. Its 2026-11-11 contract reports configurable isolated listeners, `dev-fake` auth and discovery implemented; a browser-trusted peer certificate remains outstanding. No Cherry files, services, data or devices will be changed here.
- Android Go/native/repository gate and Go race tests pass again. Private iOS static analysis and the previously pending synthetic Android wrong-origin/routing smoke are delegated; results must be reviewed before acceptance claims.
- Android smoke did not reach fixtures: only AVDs Cherry/Jerry were attached; the Raspberry batch-launch attempt timed out. Main's later process inventory found no Raspberry emulator process. The tester stopped without changing preferences, app or stub state; a helper-script setup limitation prevented the retry. One implicit-selection Android MCP wait incorrectly targeted Cherry and failed; no screenshot or UI input occurred. Future tests must use explicit-serial bounded ADB only, as the project rules require. Wrong-origin/native routing remain unaccepted.
- User confirms no iOS runtime is available yet: static analysis only for this slice. macOS/device test prerequisites and PlayCover limitations are recorded in `docs/ios.md`.
- iOS artifact hygiene guards are implemented and main-reviewed: IPA/dylib/provisioning files and extracted `.app`/`Payload` trees are rejected by `check-repo`; mixed-case/nested synthetic regressions and the full gate pass. User subsequently made Raspberry AVD available; explicit-serial routing smoke was redelegated, with no result yet.
- First iOS static report and key IDA evidence main-reviewed: signature-verification failures feed event 6 and a debugger check feeds event 8, but blocking enforcement is not established. A targeted downstream event-consumer trace is delegated; do not label iOS weaker or invent a compatibility byte patch yet. Public baseline/findings and macOS prerequisites are in `docs/ios.md`; private evidence is `%TEMP%\opencode\raspberry\ios-airarmor-20261112\`.
- iOS downstream trace main-reviewed: event 6 can reach the registered app callback, a write-once abnormal-state latch at manager `+52`, and an `[AA-006]` generic-message submission. Mask `0x672` classifies the same abnormal set as Android ({1,4,5,6,9,10}); the final generic-message handler/re-sign trigger remain unresolved. Do not retain the earlier event-list-only reading or infer weakness from the separate `CNaCheatingBlockPopup` branch not being used. Raw consumer-predicate evidence is being preserved; no more tracing or iOS patch is required for this slice.
- iOS static slice complete: main inspected the appended raw setter/consumer/predicate disassembly and pseudocode (`ida-evidence.txt` lines 1335–1632). Unsigned range handling makes state 0 and states above 10 normal in the compact predicate; within 1–10 the abnormal set exactly matches Android. No iOS runtime, signing/installability, final message-effect or routing/login acceptance is claimed. Further iOS compatibility implementation waits on those explicit unknowns, not on an assumption that the SDK is missing or weaker.
- Android tooling recovery: private `%TEMP%\opencode\raspberry\routing-20261112\scripts\raspberry-adb.ps1` now supplies bounded explicit-serial calls, Raspberry identity rechecks and binary-safe private captures; its README gives invocations. Main reviewed it and reran the Windows PowerShell 5.1 host selftest successfully after fixing a PS7-only generic call. Tester is redelegated to execute the existing `preflight` entry first, not recreate the helper. This helper is not a permission bypass and must not be used on other AVDs.
- [V tester preflight] Raspberry is now verified at `emulator-5559`, 1290×2796, and the owned stub PID/executable/listeners match its private config. App/package/descriptor and routing checks still did not run: passing array arguments through `powershell -File` failed. A small private argv-forwarding wrapper is being prepared; no app action, fixture or preference mutation has occurred.


## 2026-11-20 → 2026-11-21 — iOS routing, Discord sign-in, asset download, auto-guest-entry, WebView router, and CLI promotion

### HANDOFF INITIATED — 2026-11-20 (user switching sessions)

Receiving agent: this chat has no prior context. Read this section first, then [AGENTS.md](AGENTS.md), [CONTRACT.md](CONTRACT.md), and `docs/ios.md`. Read Cherry's `.agents/CONTRACT.md` only; do not edit Cherry. Append **HANDOFF ACCEPTED** after loading context, with any corrections. Older handoff pairs stay in HISTORY. The chronological notes below are background, not the resume point.

**Stopped for handoff.** No subagent or device test is running. The user is switching sessions. Keep later chat at compatibility and test-status level. Do not restate binary-edit steps, addresses, or byte lists in chat; those details, if still needed, stay in the existing private notes.

**Goal.** Continue iOS compatibility for the user's own LINE PLAY 10.1.0 app on the existing virtual iPhone `myphone`: operator-chosen Cherry routing and Discord-only sign-in. Android is mostly working and is not the current task. Use vphone, not PlayCover. Preserve `myphone`, installed app data, and the source archive. Ask before every tool installation. Do not use global host Python. Subagents, when needed, use `openai/gpt-6-luna#max`; if quota is exhausted, stop and tell the user. Do not retry, switch models, or resume until the user says so. Cherry is read-only. Do not hard-code an operator host or port. Do not commit or push unless the user asks.

**Current milestone.** A single notice-path diagnostic that returns a simulated missing-notice error and makes no network request of its own. It does not prove routing, TLS, sign-in, or that the rest of startup networking is off. A cached closure notice is not cleared by a missing-notice result, so absence of that notice is supporting context only.

### HANDOFF ACCEPTED — 2026-11-20

Context loaded from `PLAN.md`, `AGENTS.md`, `CONTRACT.md`, `docs/ios.md`, and read-only `/Users/festivity/dev/Cherry/.agents/CONTRACT.md`.

- **V2 diagnostic & first real iOS unified-notice request passed (`36d3d91`):** fixed `0755` container `tmp` directory permission check in `RBNotice404Diagnostic.v2.dylib`, verified `RBN2` (`ready=1/entry=1/outcome=1`), promoted `RBNoticeRouteClient` / `RBNoticeRouteErrorAdapter` / `+[RBEndpoint endpointFromFileURL:error:]`, and verified `RBN3` (`ready=1/endpoint=1/entry=1/kind=1` HTTP 404 over platform TLS) on `myphone`.
- **Combined unified-notice + native socket/DNS marker routing passed (`a9a4f21`, `38138da`, `20949ae`):** added `RBAuthStore` and `RBSocketRouter`, wired `RBAuthFlowCommitter` into `RBAuthFlowCoordinator`, and verified `RBN4` (`dns_redirected=12/connect_rewritten=12`) on `myphone`.
- **In-container auth store, guest credential gate, and UIKit Discord sign-in overlay passed (`e5ba778`, `8cd2666`, `0d30284`, `d184b2d`):** added `RBAuthCallbackSanitizer`, `RBAuthGuestCredentialGate`, `RBAuthSignInSessionController`, `RBAuthUIKitSignInOverlay`, and in-app `ASWebAuthenticationSession` sheet-dismissal handoff in `RBAuthUIKitLifecycleBinding`. User completed real Discord sign-in on `myphone` (`PID 6080`), persisting `Library/Application Support/raspberry/auth.json` (105 B, `0600`) and downloading all 374 MB of first-run iOS assets after Cherry deployed `5028068` (`79b621b`).
- **Auto-guest-entry, WebView URL router, and tracked `raspberry ipa patch` CLI passed (`eee31aa`):** retargeted `NaLoginLayer::SetEndLoading` eligible tail (`0x53af68` -> `0xbfe388` `createGuestAccount`, tag 13), verified no-cookie auto-guest login (`PID 6733` -> Daily Bonus, `avcookie.na` 345 B created), cookie-present relaunch (`PID 6755` -> Daily Bonus), and live Garden stability (`device/ios-garden-10s.jpg`, zero `[AA-006]`, zero crashes). Added `RBWebURLRouter`, promoted `ios/RBRaspberryRuntime.{h,m}`, `scripts/build-ios-runtime.sh`, `internal/ipa/{patch,package}.go`, and `raspberry ipa patch`, passed `scripts/gate.sh`, and verified CLI-built `raspberry-lineplay-10.1.0-unsigned.ipa` (`d1054e7b5a12969c17ab168d7bd295ae6b6d833bc561fa468f2ff062ccb9b4f9`) launching directly into live Garden (`PID 7034`, `device/ios-cli-v1-garden.jpg`).

## HANDOFF INITIATED — 2026-11-24 (iOS SNI fix delivered and user-verified)

**Resume here. This supersedes every older handoff below.** Receiving agent with zero context: read `.agents/{AGENTS,PLAN,CONTRACT,HISTORY}.md`, `README.md`, `docs/{patches,build,usage,security,ios}.md`, and Cherry's `/Users/festivity/dev/Cherry/.agents/CONTRACT.md` (read-only). Check `git log -1`, `git status` and `origin/main`, then append **HANDOFF ACCEPTED**. No subagent, device command, capture or IDA lease is active. Cherry repo/services/data, the production host and both artifact archives are read-only for this project.

### Delivered

- **Cause [S iOS IDA + V production]:** the iOS client looped on Cherry's `egress.json` `302` redirects of static assets to R2. iOS libcurl 7.61.1 uses SecureTransport, which sets SNI only when `VERIFYHOST` is on. The game turns verification off, so iOS sent no SNI (`sni=""` in Cherry logs). The R2 custom domain refuses a handshake without SNI (TLS alert 40). `ADIGetRequest` does follow redirects.
- **Fix `e7ce16a` (`internal/ipa/curl_sni.go`):** NOP the `VERIFYHOST` gate at main-executable RVA `0x1438000` (`0x34000288` → `0xd503201f`), so every curl TLS connection sends the original host name as SNI, like Android. Trust stays off (`VERIFYPEER`=0). It is guarded by a 13-word baseline window, post-patch decode checks and the packager's independent write-window check; tests are in `internal/ipa/curl_sni_test.go` plus `patch_test.go`/`package_test.go`. `docs/patches.md` has the entry "iOS libcurl SNI".
- **Verification:** full `scripts/gate.sh` and the uncached race suite passed, and real-baseline tests ran. The private IPA pair is deterministic and differs from the user-verified keyboard-fix IPA only in those 4 bytes. `myphone` in-place upgrade: containers kept, no crash; its requests carried SNI and Cherry served them (that run stopped at the Discord gate after a server-side `checkSession` 404, which is expected). **User-verified on iPhone 15 Pro Max / iOS 27.0:** Garden, Squares and equipping clothing work. The production journal shows 176 distinct redirected files fetched once each with SNI. One exit after the first download did not recur on a second run; it is treated as a one-off by user decision. The supplied `.ips` predated the build (stock process-exit watchdog).
- **Cherry coordination:** the owner decided against a server "no SNI → serve directly" rule and accepts that unpatched iOS players stay broken until they install a rebuilt IPA. `egress.json` stays ON. CONTRACT §4 has the 2026-11-24 entries (cause, withdrawal, shipped/verified).

### Private pointers (never stage)

- Package: `${TMPDIR%/}/opencode/raspberry-ios-sni.vMaKP8/a/raspberry-lineplay-10.1.0-unsigned.ipa`, SHA-256 `6cf9cdca1cfe6d708225cdf2502ae21252f5924a4856e36f698c679f0b681256` (`b/` identical). Tester evidence is in `device/` alongside it. Distribute the patcher/instructions, never an IPA containing LINE code/assets.
- Production checks used read-only `oracle-ubuntu` (`journalctl -u cherry`, and `sudo -n` reads of `/var/lib/cherry/config/*.json`). Never print the R2 domain, endpoint or other operator values.
- `myphone` was left running and unlocked at the Discord sign-in overlay (PID 314, not signed in).

### Open (optional, not blocking)

- Android: does the Closet `/arts_item_*` downloader follow redirects? It is unchecked statically. Android sends SNI, so R2 reachability is not the issue.
- Older optional follow-ups below are unchanged: MuMu/BlueStacks/LDPlayer reports, WSA re-auth flows, AVD `Raspberry` regression with its own signer, ARMv7 runtime, refused `guest/generate` UI, Battery Saver deep-link return, Android native libcurl TLS.
- `~/.claude/agents/tester.md` model ID was corrected by the user (the old `claude-haiku-5.5` was rejected by the API).

### HANDOFF ACCEPTED — 2026-11-25 (OpenCode, Windows)

- Read all four Raspberry context files, the README and relevant docs, and Cherry's Windows contract read-only. Git was clean at `0670028`, matching `origin/main` and the remote tip; it includes SNI fix `e7ce16a`. Prior device results are historical; no device or production state was rechecked.
- New scope: the reported `DeviceNotSupportedByThinning` error on a newer iPhone. Limit this change to the IPA device allowlist; no runtime or Cherry changes.
- **Device allowlist [V host/package]:** the default `raspberry ipa patch` appends the 15 requested product identifiers to the locked `Info.plist`, preserving the original entries and every other plist byte. The main agent took over from the stopped worker, reviewed the diff and ran the full Windows gate and locked-baseline packaging race test. The latter verifies deterministic ZIP output with 3,148 retained raw members and uses a synthetic runtime dylib. No device-ready IPA was built, signed or installed; next is to rebuild, sign and test on an affected iPhone.

## HANDOFF INITIATED — 2026-11-28 (Android emulator chat text) [S + host/package + user-verified]

**Resume here.** Read `.agents/{AGENTS,PLAN,CONTRACT,HISTORY}.md` and [docs/patches.md "Android edit-text clip without a soft keyboard"](../docs/patches.md). Verify `git log -1`, `git status --short --branch` and `git ls-remote origin refs/heads/main`, then append **HANDOFF ACCEPTED**. The fix was committed by the user as `b7d76a4`; this handoff commit records user verification. Read Git for the actual delivery outcome. No subagent, device task, capture or IDA lease is active. The AVD Raspberry emulator (`emulator-5559`) may still be running from this session; it was left as is.

- **User-verified (2026-11-28):** one of the reporting players now sees what they type in the chat field. Their emulator is unknown. The user's own AVD account was not separately reported.
- **Next (only on new reports):** if a phone player reports a chat-field regression (field cut off or drawn over the keyboard), revisit the unbounded bottom edge in `Raspberry.clipEditText`.

- **Report (user):** emulator players (and the user's own AVD) cannot see what they type in the chat box; sending works.
- **Cause [S]:** stock `ArtsEditTextLayout.dispatchDraw` clips a bottom band (`getBaseClippingRect` also subtracts the top inset from the bottom). Without a soft keyboard (hardware keyboard, `show_ime_with_hard_keyboard=0`; AVD Raspberry has `hw.keyboard=yes` and the setting is `0`), the chat bar stays at the screen bottom inside that band. Details: docs/patches.md "Android edit-text clip without a soft keyboard".
- **Fix (delivered `b7d76a4`):** a same-width `classes3` swap, `Canvas.clipPath` → `Raspberry.clipEditText` (left/top/right kept, bottom unbounded). Files: `android/src/dev/raspberry/Raspberry.java`, `tools/dexpatch/.../{Edits,Refs,Main,SelfTest}.java`, `internal/patch/{dex,dex_test}.go`, `docs/patches.md`.
- **Verified [V host/package]:** `scripts/gate.ps1`, `build-dexpatch.ps1` (selftest incl. `editTextClip`), `build-dex.ps1`, `android/host-test.ps1`, both native builds. Real baseline `verify ok classes=8438 untouched=56282 edited=20`. Deterministic signed pair `%TEMP%\opencode\raspberry\chatinput-20261128\chatclip-{a,b}\raspberry-lineplay-10.1.0.0.apk`: 66,801,622 B, SHA-256 `d2002eee6162a5adc9fb26f907efd6e5a8d5c96a2eca79d18aa5675326d46cc0`, distribution signer. Against `samsung-got2-b`, only `classes3.dex`, `classes5.dex` and `META-INF` signatures differ; both native libraries are identical. Built by private `build-chatclip.ps1`.
- **Device:** installed in place on AVD Raspberry (`emulator-5559`). The app launches to the existing new-avatar intro. That AVD account has no avatar or chat yet, so the fix was not exercised there; it is user-verified by a player instead (above).
- **Note:** a pre-fix launch hit one ANR ("Input dispatching timed out") from a tap about 70 s after a cold boot at system load 10 (swiftshader + translation). It is not an app defect.

### HANDOFF ACCEPTED — 2026-11-29 (Claude Code, Windows)

- Read all four context files. Git was clean at `7865faa`, matching `origin/main`. No device or IDA state carried over.
- New scope (user): an optional QoL patch reusing the Closet page bar in the Interior, Fashion and Face shops on Android and iOS, plus a split between compatibility and QoL patches. Delivered as `81a3964`. It is user-verified on iOS (iPhone 15 Pro Max) and AVD-verified on Android. PLAN's 2026-11-29 handoff supersedes this block.
