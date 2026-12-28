Name: sysdhardener
Version: 0.13.0
Release: 1%{?dist}
Summary: Generate systemd hardening recommendations from syscall evidence
License: MIT
URL: https://github.com/Xyz00777/sysdhardener
ExclusiveArch: x86_64 aarch64
Source0: %{name}-linux-%{_arch}.tar.gz
Source1: stage-assets.sh

# Preserve the prebuilt binary and the BPF object's debug/BTF sections.
%global debug_package %{nil}
%global __brp_strip %{nil}
%global __brp_strip_static_archive %{nil}
%global __brp_strip_comment_note %{nil}

%description
Observe Linux processes and analyze syscall evidence for provisional
systemd service hardening recommendations.

%prep
echo '%{archive_sha256}  %{SOURCE0}' | sha256sum -c -
%setup -q -c

%install
bash "%{SOURCE1}" "%{buildroot}%{_prefix}" "%{version}"

%files
%{_bindir}/sysdhardener
%{_datadir}/sysdhardener
%{_datadir}/bash-completion/completions/sysdhardener
%{_datadir}/zsh/site-functions/_sysdhardener
%{_datadir}/fish/vendor_completions.d/sysdhardener.fish
%{_mandir}/man1/sysdhardener*.1*
%doc %{_datadir}/doc/sysdhardener
%license %{_datadir}/licenses/sysdhardener
