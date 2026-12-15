<div align="center">

# MappleAuth

**Hybrid Authentication, Java-Bedrock Account Sync (SJB), and Alt Detection for Paper 1.21.6+, Velocity, and BungeeCord**

[![Java](https://img.shields.io/badge/Java-21-orange?style=for-the-badge&logo=openjdk&logoColor=white)](https://adoptium.net/)
[![PaperMC](https://img.shields.io/badge/Paper-1.21.6--26.3%2B-blue?style=for-the-badge&logo=minecraft&logoColor=white)](https://papermc.io/)
[![Proxy](https://img.shields.io/badge/Proxy-Velocity%20%7C%20BungeeCord-00b894?style=for-the-badge)](https://papermc.io/software/velocity)
[![Floodgate](https://img.shields.io/badge/Supports-Floodgate%202.2%2B-blueviolet?style=for-the-badge)](https://geysermc.org/)
[![License: GPL v2](https://img.shields.io/badge/License-GPLv2-red?style=for-the-badge)](./LICENSE)

[Features](#-features) • [Quick Start](#-quick-start) • [Auth Flow](#-authentication-flow) • [SJB Sync](#-synchronization-java-bedrock-sjb) • [Commands](#-commands) • [Build](#-building-from-source)

</div>

---

## 📖 What MappleAuth Does

Most servers split their playerbase across three launchers: paid Microsoft accounts, offline/cracked Java clients, and Bedrock players joining through Geyser. MappleAuth handles all three from a single file (`MappleAuth-1.1.2.jar`) that runs on **Velocity**, **BungeeCord**, and **Paper / Purpur / Folia (`1.21.6 - 26.3+`)**.

### ✨ Features

- **Automatic Official Verification**: Encrypts the login packet on the fast path, checks Mojang's Session Server, injects the player's skin, and caches the lookup locally (`mojang-cache-hours`) so repeat joins don't hammer Mojang.
- **Crack Protection & Virtual Limbo**: Hashes passwords with **BCrypt**, enforces username/weak-password rules, remembers IP-bound sessions for auto-login, and locks unauthenticated players in place. While in Limbo, MappleAuth can hide their inventory at the packet level (`hide-inventory`) and restrict commands to an explicit whitelist (`allowed-commands`).
- **Network Transfer Guard**: When running on Velocity or BungeeCord, any unauthenticated player who gets pulled to another server by a third-party plugin is immediately sent back to the Lobby. After 5 forced transfer attempts, the proxy disconnects them.
- **Official Name Lock & ToS Dialog**: Once an Official player claims a username, Crack launchers can't spoof it. If `allow-cracked-on-official-name` is `true` and the Official owner hasn't joined yet, a Crack player can still register after accepting a native Paper ToS dialog warning them that the real owner can claim the name later.
- **Sensitive Command Log Redaction**: Passwords typed in `/login`, `/register`, `/changepassword`, `/unlink`, and their aliases are stripped before hitting Paper (Log4j), Velocity, or BungeeCord console and file logs.
- **Lightweight Alt Detection**: Tracks `(uuid, ip)` pairs asynchronously, caches exemptions in memory, alerts online staff when thresholds trip, and marks SJB-linked accounts as `[SJB LINKED]` so cross-platform players don't trigger false alarms.
- **Java-Bedrock Identity Sync (SJB)**: Merges a player's Java profile and Bedrock XUID under one UUID instead of keeping a separate `.Name` Floodgate account.

---

## 🚀 Quick Start

### Requirements

| Component | Version | When You Need It | Notes |
| :--- | :--- | :--- | :--- |
| **Java** | `21+` | Always | Runtime target |
| **Velocity / BungeeCord** | `3.4.0+` / `1.21+` | Proxy setups | Handles Mojang encryption, routing guard, and the database |
| **Paper / Purpur / Folia** | `1.21.6 - 26.3+` | Standalone or Auth Lobby | Runs Virtual Limbo and the native ToS dialog |
| **ProtocolLib** | `5.4.0+` (`5.5+` on 1.21.11+) | Standalone Paper (optional on Bridge) | Needed for login packet interception on Standalone and optional `hide-inventory` on Bridge |
| **Floodgate** | `2.2.5+` | Bedrock / SJB | Install on the Proxy (or Standalone Paper); Bridge backends don't need it |
| **SQLite / MySQL** | Built-in / `8.x` | Always | Stored on the Proxy or Standalone server; Bridge backends need zero DB config |

### Choose Your Setup

#### Option 1: Proxy + Auth/Lobby Bridge (Recommended)
1. Drop `MappleAuth-1.1.2.jar` into your **Proxy** `plugins/` folder (with Geyser + Floodgate on the Proxy if you support Bedrock).
2. Start the Proxy once so it generates `config.yml` (`config-proxy.yml` template), a 48-character `proxy.bridge.shared-secret`, and the database inside `data/`.
3. Drop the exact same `MappleAuth-1.1.2.jar` into your **Auth/Lobby Paper** `plugins/` folder and start it once; it detects Paper forwarding automatically and creates a minimal `config-paper-bridge.yml` (`proxy.bridge.enabled: true`).
4. Copy `proxy.bridge.shared-secret` from the Proxy's `config.yml` into the Auth Paper `config.yml`, and list your lobby servers in `proxy.routing.auth-servers` (for example `["auth", "lobby"]`). Gameplay servers like Survival or Skyblock don't need MappleAuth at all.

> [!TIP]
> **Proxy-Only Mode:** Don't want a plugin on your Auth Lobby? Set `proxy.bridge.enabled: false` on the Proxy and omit the JAR from Paper. MappleAuth will still block chat, commands, and server switches at the proxy layer until `/login` succeeds.

#### Option 2: Standalone Paper / Purpur / Folia
1. Put **ProtocolLib** (plus Geyser and Floodgate if you support Bedrock) and `MappleAuth-1.1.2.jar` into `plugins/`.
2. Start the server once to generate `config.yml` (`config-standalone.yml` template) and `plugins/MappleAuth/data/database.db`.

<details>
<summary><b>View Standalone config.yml Reference</b></summary>

```yaml
database:
  type: SQLITE # SQLITE or MYSQL
  mysql:
    host: ""
    port: 3306
    database: ""
    username: ""
    password: ""
    use-ssl: false
  sqlite:
    file: database.db

settings:
  debug: false
  mojang-cache-hours: 24
  title-duration-seconds: 5
  tab-heads-mode: OFFICIAL_ONLY # ALL, OFFICIAL_ONLY, or DISABLED

  bedrock:
    prefix: "."
    # OFFICIAL = Only verified Official Java accounts can link via SJB
    # BOTH     = Official and Crack Java accounts can link (skips extra DB check)
    sjb-mode: OFFICIAL

  alts:
    enabled: true
    strict-mode: false # false = staff alerts only, true = kick when limit exceeded
    max-accounts-per-ip: 3
    max-concurrent-per-ip: 2
    alert-staff-on-join: true
    alert-threshold: 2
    exempt-official-accounts: true

  cracked:
    session-duration-hours: 3
    max-failed-attempts: 5
    timeout-seconds: 60
    hide-inventory: true
    allowed-commands: []
    block-username-as-password: true
    blocked-passwords:
      - "123456"
      - "password"

  allow-cracked-on-official-name: true
  enable-tos-dialog: true
```

</details>

---

## 🧭 Authentication Flow

Every incoming connection goes through packet-level checks before the player ever spawns into the world.

1. **Bedrock Check**: Floodgate connections carry a verified Xbox Live XUID. Unlinked Bedrock players auto-login right away; SJB-linked players enter the SJB session handoff pipeline.
2. **Official-Locked Username**: If the username is already locked as Official in the database, only a genuine Official launcher passes Mojang encryption. Any Crack client using that name gets kicked immediately.
3. **Unclaimed Username**: MappleAuth checks Mojang (using the local L2 cache first). If the name doesn't exist on Mojang, the player goes straight into Crack Virtual Limbo to `/register` or `/login`.
4. **Unclaimed Official Name**: If the name exists on Mojang and an Official launcher joins, it verifies, injects the Official skin, claims the lock, and logs in automatically. If a Crack launcher joins instead, `allow-cracked-on-official-name: false` kicks them; setting it to `true` lets them into Limbo after they accept the first-join ToS warning dialog.

```mermaid
flowchart TD
    A[Incoming Connection] --> B{Floodgate / Bedrock?}
    B -- Yes --> C[SJB / Bedrock Pipeline]
    B -- No --> D{Username Official-Locked?}

    D -- Yes --> E{Official Launcher?}
    E -- No --> F[Kick: Anti-Spoofing Protection]
    E -- Yes --> G[Fast-Path Mojang Encryption & Verify]
    G -- Valid --> H[Official Auto-Login + Skin Inject]
    G -- Invalid --> F

    D -- No --> I{Exists on Mojang?}
    I -- No --> J[Virtual Limbo: /register or /login]
    I -- Yes --> K{Official Launcher?}
    K -- Yes --> G
    K -- No --> L{allow-cracked-on-official-name?}
    L -- false --> F
    L -- true --> M[Virtual Limbo + First-Join ToS Dialog]
```

---

## 🔗 Synchronization Java-Bedrock (SJB)

Standard Floodgate setups treat Bedrock players as separate accounts prefixed with `.`, which splits inventories, ranks, claims, and balances across two UUIDs. **SJB** fixes that by binding a Bedrock Xbox Live XUID to a Java profile so both platforms share one identity.

- **Two-Way Linking**: Players can start `/sync` from either Java or Bedrock using a 6-digit code that expires after 10 minutes.
- **Policy Control (`sjb-mode`)**: Keep `OFFICIAL` if you only want Microsoft-verified Java accounts linking to Bedrock, or switch to `BOTH` to allow Crack accounts too while skipping the extra Official check.
- **Clean Session Handoff**: If you're logged in on PC and open Minecraft on your phone, MappleAuth disconnects the active session cleanly and blocks simultaneous handshake race conditions.

> [!WARNING]
> Only switch `sjb-mode` to `BOTH` if you trust your Crack password policy. With `OFFICIAL` (the default), someone can't guess a weak Crack password and bind their Bedrock XUID to steal an account.

### 1. Linking Two Accounts

```mermaid
flowchart LR
    subgraph Step1 ["Step 1: Generate 6-Digit Code (10m Expiry)"]
        A1["Run /sync &lt;TargetName&gt;"] --> A2{"sjb-mode == OFFICIAL?"}
        A2 -- Yes --> A3["Verify Java Account is Official"]
        A2 -- No (BOTH) --> A4["Skip DB Official Check"]
        A3 -- Verified --> A5["Issue 6-Digit Token"]
        A4 --> A5
    end

    subgraph Step2 ["Step 2: Confirm on Partner Platform"]
        B1["Join on the Other Platform"] --> B2["Run /sync &lt;6-Digit-Token&gt;"]
        B2 --> B3["Bind XUID ↔ Java UUID in DB & Cache"]
        B3 --> B4["Kick Unlinked Bedrock Session to Apply SJB"]
    end

    Step1 --> Step2
```

### 2. Login & Session Handoff

```mermaid
flowchart TD
    S1[Bedrock Handshake] --> S2{XUID Linked in SJB?}
    S2 -- No --> S3[Standard Bedrock Auto-Login]
    S2 -- Yes --> S4[Strip Prefix & Load Linked Java Profile]
    S4 --> S5{Java Session Online?}
    S5 -- Yes --> S6[Disconnect Java Session: Logged in from Bedrock]
    S5 -- No --> S7[Hold Pre-Login Lock Against Race Conditions]
    S6 --> S7
    S7 --> S8[Run Floodgate, UUID & Username Guards]
    S8 --> S9[Spawn with Unified Profile]

    J1[Linked Player Joins on Java] --> J2{Bedrock Mid-Handshake?}
    J2 -- Yes --> J3[Hold Java Login Until Handshake Finishes]
    J2 -- No --> J4{Bedrock Session Online?}
    J4 -- Yes --> J5[Disconnect Bedrock Session]
    J5 --> J6[Continue Standard Official / Crack Auth]
    J4 -- No --> J6
```

---

## 💻 Commands

### Player Commands

| Command | Aliases | What It Does | Permission |
| :--- | :--- | :--- | :--- |
| `/login <password>` | `/l`, `/mauth login` | Log in to a Crack account | `mappleauth.player.login` |
| `/register <password> <confirm>` | `/reg`, `/mauth register` | Register a new Crack account | `mappleauth.player.register` |
| `/logout` | `/mauth logout` | End your active auto-login session | `mappleauth.player.logout` |
| `/changepassword <old> <new>` | `/changepw`, `/mauth changepw` | Change your Crack password | `mappleauth.player.changepassword` |
| `/mauth profile` | — | Check your account type, session, and SJB status | `mappleauth.player.profile` |
| `/sync [code\|name\|unlink]` | `/mauth sync` | Link or unlink Java and Bedrock accounts | `mappleauth.player.sync` |

### Admin Commands

Base command: `/mappleauthadmin` (aliases: `/mauthadmin`, `/authadmin`). Works in-game and from the server or proxy console.

| Subcommand | What It Does | Permission |
| :--- | :--- | :--- |
| `/mauthadmin profile <user\|uuid>` | Inspect full account metadata and SJB XUID binding | `mappleauth.admin.profile` |
| `/mauthadmin alts <player>` | List accounts sharing IP history with a player | `mappleauth.admin.alts` |
| `/mauthadmin checkip <ip>` | Check all online and historical accounts on an IP | `mappleauth.admin.checkip` |
| `/mauthadmin exemptalt <add\|remove\|list>` | Manage alt-detection exemptions for players or IPs | `mappleauth.admin.exemptalt` |
| `/mauthadmin lock <player>` | Lock a username as a verified Official account | `mappleauth.admin.lock` |
| `/mauthadmin unlock <player>` | Remove Official lock protection from a username | `mappleauth.admin.unlock` |
| `/mauthadmin forcelink <user> <xuid> [tag]` | Manually bind a Bedrock XUID to a Java profile | `mappleauth.admin.forcelink` |
| `/mauthadmin unlink <player>` | Remove an active SJB link from an account | `mappleauth.admin.unlink` |
| `/mauthadmin setpassword <player> <pw>` | Force-reset a Crack account's password | `mappleauth.admin.setpassword` |
| `/mauthadmin unregister <player>` | Delete a player's authentication record from the DB | `mappleauth.admin.unregister` |
| `/mauthadmin reload` | Reload `config.yml` and refresh in-memory caches | `mappleauth.admin.reload` |

<details>
<summary><b>View Full Permission Tree</b></summary>

| Permission Node | Default | Scope |
| :--- | :---: | :--- |
| `mappleauth.player.*` | `true` | All standard player commands |
| `mappleauth.player.login` | `true` | `/login` |
| `mappleauth.player.register` | `true` | `/register` |
| `mappleauth.player.logout` | `true` | `/logout` |
| `mappleauth.player.changepassword` | `true` | `/changepassword` |
| `mappleauth.player.profile` | `true` | `/mauth profile` |
| `mappleauth.player.sync` | `true` | `/sync` |
| `mappleauth.admin.*` | `op` | All admin commands except `reload` |
| `mappleauth.admin.notify` | `op` | Receive `[Alt Alert]` broadcasts when alts join |
| `mappleauth.admin.alts` | `op` | `/mauthadmin alts` |
| `mappleauth.admin.checkip` | `op` | `/mauthadmin checkip` |
| `mappleauth.admin.exemptalt` | `op` | `/mauthadmin exemptalt` |
| `mappleauth.admin.reload` | `op` | `/mauthadmin reload` |

</details>

---

## 🛠️ Building from Source

```bash
git clone https://github.com/ImJopehhh/mappleauth.git
cd mappleauth
mvn clean verify
```

The shaded Universal JAR lands at `target/MappleAuth-1.1.2.jar`. If you want a fast local build without running the test suite, run `mvn clean package -DskipTests`.

---

## 📜 License

Licensed under the **GNU General Public License v2.0 (GPL-2.0)**; see [LICENSE](./LICENSE) for details. Modified or derivative distributions must stay open-source under GPL-2.0 and carry no warranty.

---

<div align="center">

Made with ❤️ by **ImJopehhh** • **MappleProject**

</div>
