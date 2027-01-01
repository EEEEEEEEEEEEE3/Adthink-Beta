# Adthink Beta

Adthink Beta is the test home for experimental Adthink work: QoS experiments, anti-censorship settings, post-quantum DNS encryption, and storage and RAM work. Beta builds are unstable. Use the stable app for daily use.

- Stable repo: https://github.com/EEEEEEEEEEEEE3/Adthink
- Stable site: https://eeeeeeeeeeeee3.github.io/Adthink/

## Download

- arm64-v8a (phones and tablets): https://github.com/EEEEEEEEEEEEE3/Adthink-Beta/releases/download/v1.1.0-beta3/beta-arm64-v8a.apk
- x86_64 (emulators and Chromebooks): https://github.com/EEEEEEEEEEEEE3/Adthink-Beta/releases/download/v1.1.0-beta3/beta-x86_64.apk
- arm64-v8a: 15,501,096 bytes, SHA-256 `fca35b9e7caca5f1f891676552b41dd4b3f23419e76445121511093af80f7db9`
- x86_64: 16,597,442 bytes, SHA-256 `448acbe755037966bafe0dd3a370bd3a8b9029ab31d5189016ba41258097dea3`

The beta uses the same debug key as the stable app. You can install it over stable v1.0.4. Do not keep both on the same device.

## What's new in v1.1.0-beta3

### Stable 1.0.3 and 1.0.4 fixes are now in beta

- The VPN excludes Adthink's own DNS engine (`addDisallowedApplication`), so the engine's DoH/DoH3/DoQ sockets do not go into the tunnel.
- `allowBypass`, `setMetered(false)`, a default network callback with `setUnderlyingNetworks`, and `allowFamily` for IPv4 and IPv6 in DNS-only mode.
- Manifest: `SUPPORTS_LOCKDOWN` is `false`. If lockdown is already on, the app shows a clear message and does not start a tunnel that blocks the device.
- DNS engine: if the parallel pool (DoQ + DoH3 + DoH) fails, a TCP fallback pass retries DoH, DoT and TCP DNS servers in order. Errors are one clear summary.
- Gaming and Streaming profiles no longer prefer IPv6 by default.
- v1.0.4 fixes: `setMetered(false)` is guarded for Android 10+ (no crash on Android 8/9), the stop/start race is fixed, the service returns `START_NOT_STICKY` and stops on a null intent, and `allowFamily` works on Android 10-12.
- Last-resort DNS fallback: if every configured server and the TCP fallback pass fail, the engine tries your bootstrap DNS servers as plain DNS and logs `fallback <server>`. In beta, this fallback is skipped when Encrypted DNS only or a proxy is on.

### Low-level settings · beta

- New Settings section **Low-level settings · beta** with a **Post-quantum cryptography** toggle. It is on by default.
- It uses the hybrid `X25519 + ML-KEM-768` (`X25519MLKEM768`) key exchange for DoH, DoT and DoQ. This is the same option as AdGuard for Android's Low-level settings -> DNS protection.
- When the toggle is off, Adthink uses classic `X25519`. Servers without post-quantum support fall back to classic `X25519` automatically.
- Post-quantum handshakes send about 1.2 KB instead of about 32 bytes at connection start. This may add a small delay on slow devices.

## Earlier beta features (v1.1.0-beta2)

### Experimental QoS

- Round-robin DNS pools: spread queries over the pool, then fail over in order.
- Serve stale answers: if every DNS server fails, Adthink returns an old cached answer (up to 24 hours old, 30 s TTL) instead of an error. You can turn this on or off in Settings.
- Cache-hit and stale counters on Home.

### Anti-censorship (beta)

- Auto proxy for Orbot/Tor: when Orbot runs on the device, Adthink finds its local proxy (ports 9050, 8118 or 1080) and sends DNS through it.
- Manual proxy: set your own `socks5://host:port` or `http://host:port` proxy URL.
- Encrypted DNS only: block plain `udp://` and `tcp://` DNS servers to stop DNS leaks and hijacking.

Proxy notes:

- Through a proxy, Adthink supports DoH (`https://`), DoT (`tls://`) and TCP DNS (`tcp://`).
- DoQ (`quic://`), DoH3 (`h3://`) and plain UDP (`udp://`) are skipped while a proxy is on. Add a DoH or DoT server to the pool.
- The proxy status is shown in Settings.

### More detailed app

- Home: top queried and top blocked domains.
- Logs: search box and filters for All, Blocked, Allowed and Errors.
- Rules: custom blocked domains, next to blocklist files and the allowlist.

### Storage and RAM

- Hashed block rules: lower RAM for large blocklists.
- Custom vector icons: removed the big material-icons-extended library.
- R8-minified release build.
- One APK per CPU type, so the download and install are smaller.

### VPN service

The VPN service uses the same working setup as Rethink DNS:

- Foreground service types `systemExempted|connectedDevice`.
- `allowFamily` for IPv4 and IPv6 in DNS-only mode.
- Configure intent and main-thread `establish()`.
- A short in-app info dialog before the Android VPN connection request.

## Install

Install the APK for your CPU:

- `arm64-v8a`: phones and tablets.
- `x86_64`: emulators and Chromebooks.

The APK is debug-signed. Allow install from unknown sources for your browser or file manager.

## Build from source

1. Install Go, gomobile, Android SDK (API 37), NDK and JDK 17.
2. Build the engine library:
   `cd adthink-engine && gomobile bind -target=android -androidapi 24 -javapkg=com.adthink -o build/adthink-engine.aar ./engine`
3. Copy it into the app: `cp build/adthink-engine.aar ../adthink-app/app/libs/adthink-engine.aar`
4. Build the app: `cd adthink-app && ./gradlew assembleRelease`

Set `ANDROID_HOME` to your Android SDK first. The APKs are in `adthink-app/app/build/outputs/apk/release/`.

## Source layout

- `adthink-engine/`: Go engine (TUN DNS loop, hashed rules, pools, proxy, QoS, post-quantum toggle, AdGuard dnsproxy).
- `adthink-app/`: Android app (Kotlin, Compose). The VPN service is `adthink-app/app/src/main/java/com/adthink/vpn/AdthinkVpnService.kt`, declared in `adthink-app/app/src/main/AndroidManifest.xml`.
- `docs/`: landing page.

## Tests

- Go engine unit tests pass (rules, cache, stale answers, round-robin, proxy, post-quantum toggle, loopback DoQ/DoH3).
- Tested on an Android 17 (API 37) x86_64 emulator.

## Known limits

- ODoH is not included yet. dnsproxy does not support ODoH.
- The tunnel handles IPv4 UDP DNS only. TCP DNS fallback inside the tunnel is not included.
- Debug-signed build.
- Tested on an Android 17 x86_64 emulator only. Not yet tested on a physical Samsung tablet with One UI 9 / Android 16.
- Post-quantum cryptography needs a DNS server that supports it (for example AdGuard DNS). Other servers use classic X25519.
- Proxy mode supports DoH, DoT and TCP DNS servers. It skips DoQ, DoH3 and plain UDP.
- Auto proxy needs Orbot running on the same device. If no local proxy is found, Adthink uses a direct connection.

## License

MIT
