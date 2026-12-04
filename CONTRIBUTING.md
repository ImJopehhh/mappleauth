# Contributing to MappleAuth

Thanks for your interest in contributing to **MappleAuth**. Please follow these guidelines to keep contributions clean, safe, and compatible across Paper, Purpur, and Folia.

## Prerequisites

- **Java:** 21+
- **Build Tool:** Apache Maven 3.8+
- **Target Platform:** Paper, Purpur, or Folia `1.21.6+` (Spigot/CraftBukkit is not supported)

## Local Development & Testing

```bash
# Fork and clone the repository
git clone https://github.com/ImJopehhh/mappleauth.git
cd mappleauth

# Run the unit test suite
mvn clean test

# Build the shaded plugin JAR
mvn clean package
```

The compiled shaded JAR is generated in `target/`.

## Engineering Standards

1. **Folia & Concurrency Safety:**
   - Never use legacy `BukkitScheduler` or `BukkitTask`; always use `SchedulerUtil` (Paper Unified Schedulers).
   - Never run blocking JDBC or HTTP calls on main/region threads or `ForkJoinPool.commonPool()`. Use `PluginExecutors` (`dbExecutor` for I/O, `bcryptExecutor` for password hashing).
2. **Security & Data Integrity:**
   - Always use parameterized `PreparedStatement` queries—never concatenate user input into SQL.
   - Never commit `.env`, database files, credentials, or private tokens.
   - Preserve fail-closed authentication behavior when verifying Official, Crack, or Floodgate/SJB identities.
3. **Dependencies:**
   - Keep `ProtocolLib` as a required dependency and `floodgate` as an optional `softdepend`. Do not add `Geyser` as a plugin dependency.
4. **Testing:**
   - Add or update JUnit 5 unit tests for bug fixes and new behavior.
   - Ensure `mvn clean test` passes with zero failures before opening a Pull Request.

## Submitting Issues & Pull Requests

- **Issues:** Use the provided [Bug Report](.github/ISSUE_TEMPLATE/bug_report.yml) or [Feature Suggestion](.github/ISSUE_TEMPLATE/suggestion.yml) forms.
- **Pull Requests:**
  1. Create a focused branch from `main`.
  2. Use clear, descriptive commit messages (e.g., `fix(auth): ...`, `feat(sjb): ...`).
  3. Fill out the [Pull Request Template](.github/pull_request_template.md) completely.

## License

By contributing, you agree that your contributions will be licensed under the **GNU General Public License v2.0 (GPL-2.0)** — see [LICENSE](LICENSE).
