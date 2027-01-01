# Adthink Beta

Adthink Beta is the test home for experimental Adthink work: QoS experiments, anti-censorship settings, and storage and RAM work. Beta builds are unstable. Use the stable app for daily use.

- Stable repo: https://github.com/EEEEEEEEEEEEE3/Adthink
- Stable site: https://eeeeeeeeeeeee3.github.io/Adthink/

## Download

- arm64-v8a (phones and tablets): https://github.com/EEEEEEEEEEEEE3/Adthink-Beta/releases/download/v1.1.0-beta2/adthink-beta-arm64-v8a.apk
- x86_64 (emulators and Chromebooks): https://github.com/EEEEEEEEEEEEE3/Adthink-Beta/releases/download/v1.1.0-beta2/adthink-beta-x86_64.apk
- Sizes and SHA-256 are in the release notes.

The beta uses the same debug key as the stable app. You can install it over stable v1.0.2. Do not keep both on the same device.

## What's new in v1.1.0-beta2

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

- `adthink-engine/`: Go engine (TUN DNS loop, hashed rules, pools, proxy, QoS, AdGuard dnsproxy).
- `adthink-app/`: Android app (Kotlin, Compose). The VPN service is `adthink-app/app/src/main/java/com/adthink/vpn/AdthinkVpnService.kt`, declared in `adthink-app/app/src/main/AndroidManifest.xml`.
- `docs/`: landing page.

## Tests

- Go engine unit tests pass (rules, cache, stale answers, round-robin, proxy, loopback DoQ/DoH3).
- Tested on an Android 17 (API 37) x86_64 emulator.

## Known limits

- ODoH is not included yet. dnsproxy does not support ODoH.
- The tunnel handles IPv4 UDP DNS only. TCP DNS fallback inside the tunnel is not included.
- Debug-signed build.
- Tested on an Android 17 x86_64 emulator only. Not yet tested on a physical Samsung tablet with One UI 9 / Android 16.
- Proxy mode supports DoH, DoT and TCP DNS servers. It skips DoQ, DoH3 and plain UDP.
- Auto proxy needs Orbot running on the same device. If no local proxy is found, Adthink uses a direct connection.

## License

MIT
