%global debug_package %{nil}
%define _build_id_links none

Name:           vampire-tap
Version:        %{?_vt_version}%{!?_vt_version:0.2.2}
Release:        1%{?dist}
Summary:        Network capture viewer and protocol analyzer
License:        GPL-3.0-or-later
URL:            https://github.com/Steven-N/vampire-tap

Requires:       libcap
Recommends:     xdg-utils

%description
Vampire Tap is a fast network capture viewer and protocol analyzer
powered by a Wireshark-compatible dissection engine with native
Linux AF_PACKET live capture and privilege-separated dumpcap.

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}
cp -a %{_vt_stage}/. %{buildroot}/

%post
if command -v setcap >/dev/null 2>&1 && [ -f %{_libexecdir}/vamptap/vamptap-dumpcap ]; then
    setcap cap_net_raw,cap_net_admin=eip %{_libexecdir}/vamptap/vamptap-dumpcap || :
fi
if command -v update-mime-database >/dev/null 2>&1; then
    update-mime-database %{_datadir}/mime >/dev/null 2>&1 || :
fi
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database %{_datadir}/applications >/dev/null 2>&1 || :
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f %{_datadir}/icons/hicolor >/dev/null 2>&1 || :
fi

%postun
if command -v update-mime-database >/dev/null 2>&1; then
    update-mime-database %{_datadir}/mime >/dev/null 2>&1 || :
fi
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database %{_datadir}/applications >/dev/null 2>&1 || :
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f %{_datadir}/icons/hicolor >/dev/null 2>&1 || :
fi

%files
%license %{_docdir}/vampire-tap/LICENSE
%license %{_docdir}/vampire-tap/THIRD_PARTY_LICENSES.md
%license %{_docdir}/vampire-tap/LICENSES
%doc %{_docdir}/vampire-tap/README.md
%{_bindir}/vamptap
%{_bindir}/tshark
%{_bindir}/dumpcap
%{_bindir}/vamptap-dumpcap
%{_bindir}/capinfos
%{_bindir}/captype
%{_bindir}/editcap
%{_bindir}/mergecap
%{_bindir}/reordercap
%{_bindir}/text2pcap
%{_bindir}/randpkt
%{_bindir}/rawshark
%{_bindir}/sharkd
%{_bindir}/dftest
%{_bindir}/mmdbresolve
%dir %{_libexecdir}/vamptap
%{_libexecdir}/vamptap/vamptap-dumpcap
%dir %{_libexecdir}/extcap
%{_libexecdir}/extcap/androiddump
%{_libexecdir}/extcap/ciscodump
%{_libexecdir}/extcap/randpktdump
%{_libexecdir}/extcap/sshdump
%{_libexecdir}/extcap/udpdump
%{_libexecdir}/extcap/wifidump
%{_datadir}/vamptap
%{_datadir}/applications/vampire-tap.desktop
%{_datadir}/mime/packages/vampire-tap.xml
%{_datadir}/icons/hicolor/scalable/apps/vampire-tap.svg

%changelog
* Mon Dec 28 2026 Steven Neville <steven44121@gmail.com> - 0.2.2-1
- Add native Windows x86_64 support, CI, and release packaging

* Mon Dec 28 2026 Steven Neville <steven44121@gmail.com> - 0.2.1-1
- Add Intel macOS (macos-x86_64) support and Linux procfs/rt_image fixes

* Mon Dec 28 2026 Steven Neville <steven44121@gmail.com> - 0.2.0-1
- Initial Linux RPM package with AF_PACKET capture and setcap on vamptap-dumpcap
