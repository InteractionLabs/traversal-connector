# Config packages

The connector's settings live in these packages. The rest of the connector
gets its settings only from `config` and `settings`.

- **`config`** (this directory) loads the settings.
- **`settings`** (`settings/`) where settings are defined. Every setting is a
  tagged field in `settings/settings.go`. `Derive` (`settings/derive.go`)
  computes the settings that come from others, and `Check`
  (`settings/check.go`) refuses settings that cannot work.

## Static and Runtime

Every setting is in one of two structs:

- **`Runtime`** settings are read each time they are used, such as once per
  pipe or request, so a new value takes effect without a restart. Code reads
  them through `cfg.Runtime()`.
- **`Static`** settings are read once, at startup, so a new value takes
  effect at the next restart. Code reads them as `cfg.Static`.

## Adding a setting

1. Add the setting to `Static` or `Runtime` in `settings/settings.go`.
2. If its value is computed from other settings, compute it in `Derive`.
3. If it must agree with other settings, check that in `Check`.

When adding a new setting, you must consider each of these tags.
See `settings/settings.go` for explanations of each.

- `key` and `env`: its name in reports and its environment variable. Always
  set both.
- `default`: its value when unset.
- `min` and `max`: bounds for a number or a duration.
- `required`: whether startup fails when it is unset.
- `ota`: whether Traversal may override it. We should bias towards enabling ota
- `show`: how its value is reported. Always set it. We should bias towards reporting

Don't give a new setting `invalid:"default"`; it exists only for older
settings.
