<div align="center">

# MappleAuth

**Modern Hybrid Authentication, Two-Way Synchronization Java-Bedrock (SJB) & Lightweight Alt Detection Engine for Paper 1.21+**

[![Java](https://img.shields.io/badge/Java-21-orange?style=for-the-badge&logo=openjdk&logoColor=white)](https://adoptium.net/)
[![PaperMC](https://img.shields.io/badge/Paper-1.21.1%2B-blue?style=for-the-badge&logo=minecraft&logoColor=white)](https://papermc.io/)
[![ProtocolLib](https://img.shields.io/badge/Requires-ProtocolLib%205.4%2B-brightgreen?style=for-the-badge)](https://www.spigotmc.org/resources/protocollib.1997/)
[![Floodgate](https://img.shields.io/badge/Supports-Floodgate%202.2%2B-blueviolet?style=for-the-badge)](https://geysermc.org/)
[![License: GPL v2](https://img.shields.io/badge/License-GPLv2-red?style=for-the-badge)](./LICENSE)

[Features](#-features) • [Architecture](#-hybrid-authentication--sjb-flow) • [Requirements](#-requirements) • [Installation](#-installation--build) • [Commands](#-commands) • [Permissions](#-permissions) • [Configuration](#%EF%B8%8F-configuration) • [License](#-license)

</div>

---

## 📖 Overview

**MappleAuth** is a high-performance hybrid authentication plugin engineered specifically for modern PaperMC servers (`1.21.1+`). It seamlessly supports **Official** (Microsoft/Mojang verified), **Crack** (Offline Mode), and **Bedrock** (Xbox Live via Geyser/Floodgate) players on a single server instance—without requiring an external proxy setup.

Unlike traditional auth plugins, MappleAuth implements packet-level handshake negotiation with **ProtocolLib** and hooks directly into **Floodgate**'s `HandshakeHandler` for true **Synchronization Java Bedrock (SJB)**, allowing Bedrock players to assume their linked Java identity, inventory, ranks, and progress seamlessly.

> [!IMPORTANT]
> MappleAuth strictly distinguishes between **Official** (Microsoft-verified Java accounts) and **Crack** (Offline Mode launchers). Official and Bedrock accounts enjoy frictionless auto-login without password prompts.

---

## ✨ Features

### 🔐 Hybrid Authentication Engine
* **Official Auto-Login:** Fast-path packet encryption and Mojang session server verification (`Official` UUID & skin texture injection) with automatic local L2 caching (`mojang-cache-hours`).
* **Crack Security:** Industry-standard **BCrypt** password hashing, configurable IP-locked auto-login sessions, and brute-force lockout protection.
* **Official Name Protection:** Lock verified Official usernames (`official-lock`) to prevent spoofing from Crack launchers, or enable **Paper Native ToS Dialogs** when allowing Crack players on unclaimed Official names.
* **Virtual Limbo Isolation:** Unauthenticated Crack players are safely frozen in a protected limbo state (invulnerable, movement/interaction/chat blocked, auto-kick on timeout).

### 🔄 Synchronization Java Bedrock (SJB)
* **True Cross-Platform Identity:** Link a Bedrock Edition (Xbox Live XUID) account to a Java Edition profile so both platforms share **one UUID, inventory, economy, rank, and progression**.
* **Two-Way Linking Workflow:** Initiate `/sync` from **either Bedrock or Java** using a time-limited 6-digit verification token (10-minute expiry).
* **Configurable SJB Policy (`sjb-mode`):**
  * `OFFICIAL` *(Recommended)* — Restricts SJB linking strictly to verified Official Microsoft Java accounts.
  * `BOTH` — Allows both Official and Crack Java accounts to link with Bedrock while skipping extra database read checks for maximum I/O efficiency.
* **Anti-Collision & Session Handoff:** Prevents dual-login race conditions during Bedrock handshake checkpoints and smoothly hands off active sessions when switching platforms.

### 🛡️ Lightweight Alt Account Detection
* **Non-Blocking IP History:** Uses a composite primary key `(uuid, ip)` to track network history asynchronously without database bloat or main-thread lag.
* **SJB-Aware Filtering:** Recognizes SJB-linked Java & Bedrock pairs as `[SJB LINKED]` so legitimate cross-platform players never trigger false-positive alt alerts.
* **In-Memory Concurrency & Exemptions:** Instant `0 ms` exemption lookups cached in memory and real-time concurrent session tracking per IP, with optional `strict-mode` enforcement or audit-only staff alerts.

---

## 🧭 Hybrid Authentication & SJB Flow

```mermaid
flowchart TD
    A[Incoming Player Connection] --> B{Floodgate / Bedrock?}
    B -- Yes --> C{Has SJB Java Link?}
    C -- Yes --> D[SJB Guard & Identity Handoff]
    D --> E[Join with Linked Java UUID & Data]
    C -- No --> F[Bedrock Auto-Login via XUID]

    B -- No --> G{Mojang Official Session?}
    G -- Official --> H[Encryption & Mojang Verification]
    H --> I[Official Auto-Login + Skin Spoof]
    G -- Crack --> J{Official Name Locked?}
    J -- Yes --> K[Kick: Anti-Spoofing Guard]
    J -- No --> L[Virtual Limbo: /login or /register]
```

---

## 📦 Requirements

| Dependency | Version | Required? | Purpose |
| :--- | :--- | :---: | :--- |
| **Java** | `21+` | ✅ Required | Runtime & compilation target |
| **PaperMC** | `1.21.1+` | ✅ Required | Server software & Paper Dialog API |
| **ProtocolLib** | `5.4.0+` | ✅ Required | Login packet & encryption handshake interception |
| **Floodgate** | `2.2.5+` | ⚪ Optional | Bedrock Edition detection & SJB Handshake API |
| **MySQL / SQLite** | `8.x` / Built-in | ✅ Required | Persistent storage via HikariCP |

---

## 🚀 Installation & Build

### Pre-built Installation
1. Install **ProtocolLib** (and **Floodgate** + **Geyser** if supporting Bedrock Edition) into your server's `plugins/` folder.
2. Drop `MappleAuth-<version>.jar` into `plugins/`.
3. Start the server once to generate `plugins/MappleAuth/config.yml`.
4. Configure your database (`MYSQL` or `SQLITE`) and SJB / Alt settings, then run `/mauthadmin reload` or restart the server.

### Building from Source

```bash
# Clone the repository
git clone https://github.com/mapple-project/mappleauth.git
cd mappleauth

# Run unit tests and build the shaded JAR
mvn clean package
```

The compiled shaded plugin will be generated at:

```text
target/MappleAuth-1.0.0-SNAPSHOT.jar
```

> [!TIP]
> To compile without running unit tests during local iteration, use `mvn clean package -DskipTests`.

---

## 💻 Commands

### Player Commands

| Command | Aliases | Description | Permission |
| :--- | :--- | :--- | :--- |
| `/login <password>` | `/l`, `/mauth login` | Authenticate into your Crack account | `mappleauth.player.login` |
| `/register <password> <confirm>` | `/reg`, `/mauth register` | Register a new Crack account | `mappleauth.player.register` |
| `/logout` | `/mauth logout` | Terminate active auto-login session | `mappleauth.player.logout` |
| `/changepassword <old> <new>` | `/changepw`, `/mauth changepw` | Update your account password | `mappleauth.player.changepassword` |
| `/mauth profile` | — | View account type, session, and SJB link status | `mappleauth.player.profile` |
| `/sync [code\|name\|unlink]` | `/mauth sync` | Link or unlink Java & Bedrock accounts (2-way) | `mappleauth.player.sync` |

### Administrator Commands

Base command: `/mappleauthadmin` (Aliases: `/mauthadmin`, `/authadmin`)

| Subcommand | Description | Permission |
| :--- | :--- | :--- |
| `/mauthadmin profile <user\|uuid>` | Inspect full account metadata and Bedrock link details | `mappleauth.admin.profile` |
| `/mauthadmin alts <player>` | Scan associated alt accounts sharing IP history | `mappleauth.admin.alts` |
| `/mauthadmin checkip <ip>` | Audit all online & historical accounts seen on an IP | `mappleauth.admin.checkip` |
| `/mauthadmin exemptalt <add\|remove\|list>` | Manage IP/player exemptions for alt detection | `mappleauth.admin.exemptalt` |
| `/mauthadmin lock <player>` | Designate/lock a username as an Official account | `mappleauth.admin.lock` |
| `/mauthadmin unlock <player>` | Remove Official lock protection from an account | `mappleauth.admin.unlock` |
| `/mauthadmin forcelink <user> <xuid> [tag]` | Administratively bind a Bedrock XUID to a Java profile | `mappleauth.admin.forcelink` |
| `/mauthadmin unlink <player>` | Remove an active SJB link from an account | `mappleauth.admin.unlink` |
| `/mauthadmin setpassword <player> <pw>` | Force-reset a Crack account password | `mappleauth.admin.setpassword` |
| `/mauthadmin unregister <player>` | Delete player authentication data from the database | `mappleauth.admin.unregister` |
| `/mauthadmin reload` | Reload `config.yml` and refresh in-memory caches | `mappleauth.admin.reload` |

---

## 🔑 Permissions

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

## ⚙️ Configuration

<details>
<summary><b>Click to view example config.yml highlights</b></summary>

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
    # OFFICIAL = Only Official Microsoft Java accounts can SJB-link
    # BOTH     = Both Official and Crack Java accounts can SJB-link (skips extra DB read)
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

---

## 📜 License

This project is licensed under the **GNU General Public License v2.0 (GPL-2.0)** — see the [LICENSE](./LICENSE) file for full details.

Under the terms of the GPL-2.0:
* ✅ **Allowed:** You may copy, modify, and redistribute this software and derivative works.
* 🔒 **Copyleft:** Any modified version or derivative work you distribute **must remain open-source** under the same GPL-2.0 license (cannot be converted into closed-source / proprietary software).
* ⚠️ **Warranty:** Provided as-is without warranty of any kind.
