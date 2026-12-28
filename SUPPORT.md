# Support and compatibility

Use [GitHub Issues](https://github.com/Xyz00777/sysdhardener/issues) for
non-sensitive bugs. Include `sysdhardener --version`, how you installed it,
architecture, kernel, systemd version, command, status and a redacted or
synthetic fixture. Follow [SECURITY.md](SECURITY.md) for sensitive reports.

Only the latest published release line is maintained. Check its attached
assets, not the current branch, for available architectures. The
[support matrix](docs/release-support.md) distinguishes offline CLI checks
from live kernel evidence. ARM emulation and container tests do not establish
ptrace, SELinux, systemd or eBPF compatibility on a host.

## Pre-1.0 changes

Patch releases aim to preserve existing flags, exit statuses and versioned
JSON contracts. For planned incompatible changes, document the replacement
and migration in the changelog and retain the deprecated interface for at
least one minor release where safe. Security or correctness fixes may
require earlier removal. Consumers should check schema versions, tolerate
new fields and reject unsupported versions rather than infer their meaning.
See [schema contracts](docs/schemas.md). Never automatically apply output
from an unreviewed upgrade.
