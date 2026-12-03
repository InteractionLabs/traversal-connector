# Config packages

The connector's settings live in these packages. The rest of the connector
gets its settings only from `config` and `settings`.

- **`config`** (this directory) loads the settings and keeps them current.
- **`settings`** (`settings/`) where settings are defined. Every setting is a
  tagged field in `settings/settings.go`. `Derive` (`settings/derive.go`)
  computes the settings that come from others, and `Check`
  (`settings/check.go`) refuses settings that cannot work.
- **`overrides`** (`overrides/`) gets Traversal's overrides file from the
  edge gateway (`overrides/fetch.go`) and reads it (`overrides/file.go`).
  Only `config` uses it.

## Static and Runtime

Every setting is in one of two structs:

- **`Runtime`** settings are read each time they are used, such as once per
  pipe or request, so a new value takes effect without a restart. Code reads
  them through `cfg.Runtime()`.
- **`Static`** settings are read once, at startup, so a new value takes
  effect at the next restart. Code reads them as `cfg.Static`.

## Reporting

`Describe` (`describe.go`) reports every setting to Traversal when the edge
controller asks: its default, local value, override, and the value it runs.
It knows no setting by name; each setting's `show` tag keeps secrets out of
it.

## Adding a setting

1. Add the setting to `Static` or `Runtime` in `settings/settings.go`.
2. If the type of the setting is not string, bool, number or duration, it must read its own value with an `UnmarshalText` method, next to the type, and write it for the report with a `MarshalText` method whose text `UnmarshalText` reads back as the same value.
3. If its value is computed from other settings, compute it in `Derive`.
4. If it must agree with other settings, check that in `Check`.

When adding a new setting, you must consider each of these tags.
See `settings/settings.go` for explanations of each.

- `key` and `env`: its name in reports and its environment variable. Always
  set both.
- `file`: whether its environment variable names a file whose contents are
  its value. The file is read again while the connector runs.
- `default`: its value when unset.
- `min` and `max`: bounds for a number or a duration.
- `required`: whether startup fails when it is unset.
- `ota`: whether Traversal may override it. We should bias towards enabling ota
- `show`: whether its value may be reported. We should bias towards reporting

Don't give a new setting `invalid:"default"`; it exists only for older
settings.
