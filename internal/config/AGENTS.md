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

## How settings are built

`build` (`build.go`) turns the text each setting is read from into settings.
It parses each one as its tags say (`tags.go`), computes the derived ones
(`derive`, in `derived.go`), then checks them all together (`check`, in
`check.go`). It knows no setting by name, so adding a setting never changes
it, or `Load`.

## Adding a setting

1. Add a field to `Static` or `Runtime` in `settings.go`.
2. If its value is computed from other settings, compute it in `derive`.
3. If it must agree with other settings, check that in `check`.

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
