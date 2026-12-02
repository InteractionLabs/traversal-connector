# Config package

This package reads the connector's settings from the environment, fills in
defaults for any that are unset, and checks them before the connector starts.
The rest of the connector gets its settings only from here.

## Where settings are defined

Every setting is a field in `settings.go`, in one of two structs:

- **`Runtime`** settings are read each time they are used, such as once per
  pipe or request, so a new value takes effect without a restart.
- **`Static`** settings are read once, at startup, so a new value takes
  effect at the next restart.

## Adding a setting

When adding a new setting, you must consider each of these tags.
See `settings.go` for explanations of each.

- `key` and `env`: its name in reports and its environment variable. Always
  set both.
- `default`: its value when unset.
- `min` and `max`: bounds for a number or a duration.
- `required`: whether startup fails when it is unset.
- `ota`: whether Traversal may override it. We should bias towards enabling ota
- `show`: whether its value may be reported. We should bias towards reporting

Don't give a new setting `invalid:"default"`; it exists only for older
settings.
