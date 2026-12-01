<div align="center">

# MappleAuth

**Modern Hybrid Authentication, Synchronization Java-Bedrock (SJB) & Lightweight Alt Detection Engine for Paper 1.21.6+**

[![Java](https://img.shields.io/badge/Java-21-orange?style=for-the-badge&logo=openjdk&logoColor=white)](https://adoptium.net/)
[![PaperMC](https://img.shields.io/badge/Paper-1.21.6--1.21.11-blue?style=for-the-badge&logo=minecraft&logoColor=white)](https://papermc.io/)
[![ProtocolLib](https://img.shields.io/badge/Requires-ProtocolLib%205.4%2B-brightgreen?style=for-the-badge)](https://www.spigotmc.org/resources/protocollib.1997/)
[![Floodgate](https://img.shields.io/badge/Supports-Floodgate%202.2%2B-blueviolet?style=for-the-badge)](https://geysermc.org/)
[![License: GPL v2](https://img.shields.io/badge/License-GPLv2-red?style=for-the-badge)](./LICENSE)

[Documentation](#-documentation) • [Installing Guide](#-installing-guide) • [Setup Guide](#%EF%B8%8F-setup-guide) • [Userflow Explained](#-userflow-explained) • [Special Feature: SJB](#-special-feature-synchronization-java-bedrock-sjb) • [License](#-license)

</div>

---

## 📖 Documentation

**MappleAuth** is a high-performance hybrid authentication plugin engineered for modern PaperMC servers (`1.21.6 - 1.21.11`). It unifies **Official** (Microsoft/Mojang verified), **Crack** (Offline Mode), and **Bedrock** (Xbox Live via Geyser/Floodgate) players on a single server without requiring an external proxy.

> [!IMPORTANT]
> MappleAuth strictly uses the **Official** and **Crack** classification—there is no "Premium" terminology. Official and Bedrock accounts enjoy frictionless auto-login, while Crack accounts are secured in a protected Virtual Limbo.

### 🔐 Core Architecture & Security Pillars

1. **Hybrid Account Classification:**
   * **Official (Microsoft Verified):** Authenticated via fast-path packet encryption and Mojang Session Server verification with automatic skin texture injection and local L2 caching (`mojang-cache-hours`).
   * **Crack (Offline Mode):** Protected by **BCrypt** password hashing, IP-bound auto-login sessions, brute-force attempt limits, and Virtual Limbo isolation (blocks movement, damage, inventory, and public chat until `/login` or `/register` completes).
   * **Bedrock (Xbox Live Verified):** Verified natively through Floodgate using Xbox Live XUID without manual password prompts.

2. **Anti-Spoofing & Official Name Protection:**
   * **Official Name Lock (`official-lock`):** Once an Official account is locked/verified, Crack launchers are strictly blocked from joining with that username (*Anti-Spoofing Protection*).
   * **Unclaimed Official Name Policy (`allow-cracked-on-official-name`):**
     * When `false` *(Strict Mode)*: Any Crack launcher attempting to use an Official Mojang username—even if unclaimed—is immediately kicked.
     * When `true` *(Conditional Tolerance)*: Crack launchers may join using an unclaimed Official username, but are presented with a **Paper Native ToS Dialog** warning that their data may be overwritten if the rightful Official owner claims the account later.

3. **Lightweight Alt Account Detection:**
   * **Non-Blocking IP History:** Records `(uuid, ip)` pairs asynchronously using a composite primary key to prevent table bloat.
   * **In-Memory Exemption Cache:** Instant `0 ms` exemption checks for whitelisted players/IPs and real-time concurrent IP session tracking.
   * **SJB-Aware Filtering:** Recognizes SJB-linked accounts as `[SJB LINKED]` so legitimate cross-platform users never trigger false-positive staff alerts.

---

## 🚀 Installing Guide

### Requirements

| Dependency | Version | Required? | Purpose |
| :--- | :--- | :---: | :--- |
| **Java** | `21+` | ✅ Required | Runtime & compilation target |
| **PaperMC** | `1.21.6 - 1.21.11` | ✅ Required | Server software & Paper Dialog API |
| **ProtocolLib** | `5.4.0+` | ✅ Required | Login packet & encryption handshake interception |
| **Floodgate** | `2.2.5+` | ⚪ Optional | Bedrock Edition detection & SJB Handshake API |
| **MySQL / SQLite** | `8.x` / Built-in | ✅ Required | Persistent storage via HikariCP |

### Pre-built Installation
1. Download and place **ProtocolLib** (plus **Geyser** & **Floodgate** if supporting Bedrock) inside your server's `plugins/` directory.
2. Place `MappleAuth-1.0.0.jar` into `plugins/`.
3. Start the server once to generate `plugins/MappleAuth/config.yml` and initialize database schemas.

### Building from Source

```bash
# Clone the repository
git clone https://github.com/ImJopehhh/mappleauth.git
cd mappleauth

# Run unit tests and build the shaded JAR
mvn clean package
```

The compiled shaded JAR will be located at:

```text
target/MappleAuth-1.0.0.jar
```

> [!TIP]
> To skip unit tests during local builds, run `mvn clean package -DskipTests`.

---

## ⚙️ Setup Guide

### 1. Database & Plugin Configuration

Edit `plugins/MappleAuth/config.yml` to match your server environment:

<details>
<summary><b>Click to view config.yml setup reference</b></summary>

```yaml
database:
  type: MYSQL # Options: SQLITE or MYSQL
  mysql:
    host: localhost
    port: 3306
    database: mappledata
    username: mappledata_user
    password: ""
    use-ssl: false

settings:
  debug: false
  mojang-cache-hours: 24
  title-duration-seconds: 5

  bedrock:
    prefix: "."
    # OFFICIAL = Only Official Microsoft Java accounts can use SJB linking
    # BOTH     = Both Official and Crack Java accounts can use SJB linking (skips extra DB read)
    sjb-mode: OFFICIAL

  alts:
    enabled: true
    strict-mode: false # false = Audit Mode (Staff alerts only), true = Enforce kicks
    max-accounts-per-ip: 3
    max-concurrent-per-ip: 2
    alert-staff-on-join: true
    alert-threshold: 2
    exempt-official-accounts: true

  cracked:
    session-duration-hours: 3
    max-failed-attempts: 5
    timeout-seconds: 60

  allow-cracked-on-official-name: true
  enable-tos-dialog: true
```

</details>

### 2. Commands

#### Player Commands

| Command | Aliases | Description | Permission |
| :--- | :--- | :--- | :--- |
| `/login <password>` | `/l`, `/mauth login` | Authenticate into your Crack account | `mappleauth.player.login` |
| `/register <password> <confirm>` | `/reg`, `/mauth register` | Register a new Crack account | `mappleauth.player.register` |
| `/logout` | `/mauth logout` | Terminate active auto-login session | `mappleauth.player.logout` |
| `/changepassword <old> <new>` | `/changepw`, `/mauth changepw` | Update your account password | `mappleauth.player.changepassword` |
| `/mauth profile` | — | View account type, session, and SJB link status | `mappleauth.player.profile` |
| `/sync [code\|name\|unlink]` | `/mauth sync` | Link or unlink accounts via SJB | `mappleauth.player.sync` |

#### Administrator Commands

Base command: `/mappleauthadmin` (Aliases: `/mauthadmin`, `/authadmin`)

| Subcommand | Description | Permission |
| :--- | :--- | :--- |
| `/mauthadmin profile <user\|uuid>` | Inspect full account metadata and XUID link | `mappleauth.admin.profile` |
| `/mauthadmin alts <player>` | Scan associated alt accounts sharing IP history | `mappleauth.admin.alts` |
| `/mauthadmin checkip <ip>` | Audit all online & historical accounts on an IP | `mappleauth.admin.checkip` |
| `/mauthadmin exemptalt <add\|remove\|list>` | Manage IP/player exemptions for alt detection | `mappleauth.admin.exemptalt` |
| `/mauthadmin lock <player>` | Lock a username as a verified Official account | `mappleauth.admin.lock` |
| `/mauthadmin unlock <player>` | Remove Official lock protection from an account | `mappleauth.admin.unlock` |
| `/mauthadmin forcelink <user> <xuid> [tag]` | Administratively bind a Bedrock XUID to a Java profile | `mappleauth.admin.forcelink` |
| `/mauthadmin unlink <player>` | Remove an active SJB link from an account | `mappleauth.admin.unlink` |
| `/mauthadmin setpassword <player> <pw>` | Force-reset a Crack account password | `mappleauth.admin.setpassword` |
| `/mauthadmin unregister <player>` | Delete player authentication data from database | `mappleauth.admin.unregister` |
| `/mauthadmin reload` | Reload `config.yml` and refresh in-memory caches | `mappleauth.admin.reload` |

### 3. Permissions

<details>
<summary><b>Click to expand full permission tree</b></summary>

| Permission Node | Default | Description |
| :--- | :---: | :--- |
| `mappleauth.player.*` | `true` | Grants all standard player authentication commands |
| `mappleauth.player.login` | `true` | Use `/login` |
| `mappleauth.player.register` | `true` | Use `/register` |
| `mappleauth.player.logout` | `true` | Use `/logout` |
| `mappleauth.player.changepassword` | `true` | Use `/changepassword` |
| `mappleauth.player.profile` | `true` | View own profile via `/mauth profile` |
| `mappleauth.player.sync` | `true` | Use `/sync` for SJB linking |
| `mappleauth.admin.*` | `op` | Grants all admin management commands (excluding `reload`) |
| `mappleauth.admin.notify` | `op` | Receive real-time `[Alt Alert]` broadcasts when suspicious alts join |
| `mappleauth.admin.alts` | `op` | Use `/mauthadmin alts` |
| `mappleauth.admin.checkip` | `op` | Use `/mauthadmin checkip` |
| `mappleauth.admin.exemptalt` | `op` | Use `/mauthadmin exemptalt` |
| `mappleauth.admin.reload` | `op` | Reload plugin configuration and caches |

</details>

---

## 🧭 Userflow Explained

When a player connects to the server, MappleAuth evaluates their handshake at the packet layer before they enter the world:

1. **Bedrock Connection:** Handled through Floodgate's verified Xbox Live XUID. If not linked via SJB, the player enters immediately with Bedrock Auto-Login; if linked via SJB, the connection enters the SJB Guard pipeline.
2. **Official Locked Account Check:** If the username is locked as Official in the database:
   * **Official Launcher:** Enters fast-path Mojang encryption and session verification.
   * **Crack Launcher:** Immediately kicked (*Anti-Spoofing Protection*).
3. **Unclaimed Username Check (Mojang API + L2 Cache):**
   * **Not an Official Mojang Name:** Proceeds directly to Crack Virtual Limbo (`/register` or `/login`).
   * **Exists on Mojang:**
     * **Official Launcher:** Completes Mojang encryption & verification, logs in automatically, injects Official skin, and claims the account.
     * **Crack Launcher:** If `allow-cracked-on-official-name` is `false`, the connection is kicked. If `true`, the player enters Crack Virtual Limbo and receives a **Paper Native ToS Dialog** warning about potential data loss if the rightful Official owner claims the name later.

```mermaid
flowchart TD
    A[Incoming Connection] --> B{Floodgate / Bedrock?}
    B -- Yes --> C[Enter SJB / Bedrock Flow]
    B -- No --> D{Username Official-Locked?}

    D -- Yes --> E{Official Launcher?}
    E -- No --> F[Kick: Anti-Spoofing Protection]
    E -- Yes --> G[Fast-Path Mojang Encryption & Verify]
    G -- Valid --> H[Official Auto-Login + Skin Inject]
    G -- Invalid --> F

    D -- No --> I{Mojang Official Account?}
    I -- No --> J[Virtual Limbo: /login or /register]
    I -- Yes --> K{Official Launcher?}
    K -- Yes --> G
    K -- No --> L{allow-cracked-on-official-name?}
    L -- false --> F
    L -- true --> M[Virtual Limbo + Paper Native ToS Dialog]
```

---

## 🌟 Special Feature: Synchronization Java-Bedrock (SJB)

**SJB (Synchronization Java-Bedrock)** is MappleAuth's flagship cross-platform identity bridge. Unlike standard Floodgate setups that treat Bedrock logins as separate accounts with a `.` prefix, SJB merges both platforms into a single unified player identity.

### Why SJB? (Key Advantages)
* **One Inventory, One Progress:** Play on PC at home and continue on mobile/console seamlessly—inventory, economy, ranks, claims, and stats stay 100% synchronized under a single UUID.
* **Two-Way Linking:** Players can initiate `/sync` from **either** side using a secure 6-digit token (10-minute expiration).
* **Configurable Security Policy (`sjb-mode`):**
  * `OFFICIAL` *(Recommended)* — Ensures only verified Official Microsoft accounts can be linked, protecting against Crack account hijacking.
  * `BOTH` — Allows Crack accounts to link as well while skipping extra database read queries to maximize I/O performance.
* **Anti-Collision & Session Handoff:** Prevents dual-login race conditions during Bedrock handshake checkpoints and gracefully disconnects an active session if the player switches devices.
* **SJB-Aware Alt Detection:** Linked pairs are flagged as `[SJB LINKED]` and excluded from suspicious alt counts.

---

### 1. Linking Flow

```mermaid
flowchart LR
    subgraph Initiation ["Step 1: Generate 6-Digit Token (10m Expiry)"]
        A1["Player runs /sync &lt;TargetName&gt;"] --> A2{"sjb-mode == OFFICIAL?"}
        A2 -- Yes --> A3["Verify Target/Initiator is Official"]
        A2 -- No (BOTH) --> A4["Skip DB Official Check (Save I/O)"]
        A3 -- Verified --> A5["Issue 6-Digit Token"]
        A4 --> A5
    end

    subgraph Confirmation ["Step 2: Confirm on Other Platform"]
        B1["Join from Partner Platform"] --> B2["Run /sync &lt;6-Digit-Token&gt;"]
        B2 --> B3["Bind XUID ↔ Java UUID in DB & Cache"]
        B3 --> B4["Kick Unlinked Bedrock Session to Apply SJB"]
    end

    Initiation --> Confirmation
```

---

### 2. SJB Flow (Login & Session Handoff)

```mermaid
flowchart TD
    S1[Bedrock Login Handshake] --> S2{XUID Registered in SJB Cache?}
    S2 -- No --> S3[Standard Bedrock Auto-Login]
    S2 -- Yes --> S4[Strip Prefix & Transform to Linked Identity]
    S4 --> S5{Partner Session Online?}
    S5 -- Yes --> S6[Disconnect Online Partner: Logged in from Bedrock]
    S5 -- No --> S7[Hold Pre-Login Lock Against Concurrent Logins]
    S6 --> S7
    S7 --> S8[Verify Floodgate Engine, UUID & Username Guards]
    S8 --> S9[Join Server with Unified Profile & SJB Welcome UI]

    J1[Linked Account Joins via Java] --> J2{Bedrock Currently in Handshake?}
    J2 -- Yes --> J3[Block Java Login Temporarily Until Handshake Finishes]
    J2 -- No --> J4{Bedrock Session Currently Online?}
    J4 -- Yes --> J5[Session Takeover: Disconnect Bedrock Session]
    J5 --> J6[Continue Standard Official / Crack Login]
    J4 -- No --> J6
```

---

## 📜 License

This project is licensed under the **GNU General Public License v2.0 (GPL-2.0)** — see the [LICENSE](./LICENSE) file for full details.

Under the terms of the GPL-2.0:
* ✅ **Allowed:** You may copy, modify, and redistribute this software and derivative works.
* 🔒 **Copyleft:** Any modified version or derivative work you distribute **must remain open-source** under the same GPL-2.0 license (cannot be converted into closed-source / proprietary software).
* ⚠️ **Warranty:** Provided as-is without warranty of any kind.
