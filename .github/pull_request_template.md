## Summary

<!-- Briefly describe what this Pull Request changes and why. -->

## Related Issue

<!-- Link any related issue(s), e.g., Closes #12 -->

## Type of Change

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] New feature / enhancement (non-breaking change that adds functionality)
- [ ] Security hardening / anti-spoof / rate-limit improvement
- [ ] Performance / concurrency / Folia scheduler improvement
- [ ] Breaking change (fix or feature that would cause existing behavior or config to change)
- [ ] Documentation / build / chores

## Target Environment

- [ ] Standalone (`Paper` / `Purpur` / `Folia 1.21.6+`)
- [ ] Proxy (`Velocity` / `BungeeCord` / `Waterfall`)
- [ ] Both / Shared core

## Testing & Verification

<!-- Describe how you tested these changes (e.g., unit tests, local Paper/Folia test server, Floodgate/SJB flow). -->

- `mvn clean test` output:
- Server version & Java version tested (if applicable):

## Checklist

- [ ] `mvn clean test` passes without failures or skipped tests.
- [ ] Async / background operations do not block the main/region thread and use Paper Unified Schedulers (`SchedulerUtil`) where entity/global access is required.
- [ ] No sensitive credentials, tokens, or `.env` files are included in the diff.
- [ ] Relevant config comments or documentation are updated if behavior or `config.yml` changed.
