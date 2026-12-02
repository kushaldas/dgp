Name: dgp-client
Version: %{dgp_version}
Release: %{dgp_release}%{?dist}
Summary: DGP directory CLI and Linux host integration
License: LicenseRef-Unspecified
Packager: Kushal Das <mail@kushaldas.in>
Requires: python3 >= 3.12
Requires: python(abi) = %{python_abi}
Requires: python3-cryptography >= 41
Requires: ca-certificates
Requires: policycoreutils
Requires: %{tpm_runtime}
%global debug_package %{nil}
%global _build_id_links none

%description
Verified HTTPS administration, Unix directory cache, SSH key lookup,
privileged home tasks, and native NSS, PAM and TPM adapters.
Uses the distribution's Python and cryptography packages.

%install
mkdir -p %{buildroot}
cp -a /pkgroot/. %{buildroot}/

%post
/sbin/ldconfig
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi

%preun
if [ "$1" = 0 ] && [ -d /run/systemd/system ]; then
    systemctl disable --now dgp-unixd.service dgp-unixd-tasks.service || :
fi

%postun
/sbin/ldconfig
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    if [ "$1" -ge 1 ]; then
        systemctl try-restart dgp-unixd-tasks.service dgp-unixd.service || :
    fi
fi

%files
/usr/bin/dgp*
/usr/lib/python3*/site-packages/*
%{_libdir}/libnss_dgp.so.2
%{_libdir}/security/pam_dgp.so
/usr/libexec/dgp-tpm
/usr/lib/systemd/system/dgp-unixd*.service
%dir /etc/dgp
%config(noreplace) %attr(0640,root,root) /etc/dgp/unixd.toml
%doc /usr/share/doc/dgp-client

%changelog
* Wed Dec 02 2026 Kushal Das <mail@kushaldas.in> - 0.1.0-1
- Package Linux client tools using distribution Python and native libraries.
