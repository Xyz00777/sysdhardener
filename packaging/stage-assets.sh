#!/usr/bin/env bash
# Run from the extracted archive or the Nix build's generated asset directory.
set -euo pipefail
share=${1:?missing staging prefix}/share
if [[ $# == 2 ]]; then
  # Native archive packages must match their declared release version.
  [[ $(./sysdhardener --version) == "sysdhardener $2" ]] || {
    echo "Expected a native sysdhardener $2 release" >&2
    exit 1
  }
  [[ -s sysdhardener-ebpf && -s man/sysdhardener.1 ]]
  install -Dm755 sysdhardener "$1/bin/sysdhardener"
  install -Dm644 sysdhardener-ebpf "$share/sysdhardener/sysdhardener-ebpf"
fi
install -Dm644 completions/sysdhardener.bash "$share/bash-completion/completions/sysdhardener"
install -Dm644 completions/_sysdhardener "$share/zsh/site-functions/_sysdhardener"
install -Dm644 completions/sysdhardener.fish "$share/fish/vendor_completions.d/sysdhardener.fish"
install -Dm644 -t "$share/sysdhardener/completions" completions/sysdhardener.{ps1,elv}
install -Dm644 -t "$share/man/man1" man/sysdhardener*.1
install -Dm644 README.md "$share/doc/sysdhardener/README.md"
install -Dm644 LICENSE "$share/licenses/sysdhardener/LICENSE"
