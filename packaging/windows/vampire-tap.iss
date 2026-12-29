; Vampire Tap - Inno Setup 6 Windows x64 installer script
; SPDX-License-Identifier: GPL-2.0-or-later
;
; Invoked by `make.ps1`:
;   ISCC.exe /DMyAppVersion=0.2.2 /DMyRepoRoot=... /DMySourceDir=... /DMyOutputDir=... /DMyOutputBase=... packaging\windows\vampire-tap.iss

#ifndef MyAppVersion
  #define MyAppVersion "0.2.2"
#endif
#ifndef MyRepoRoot
  #define MyRepoRoot "..\.."
#endif
#ifndef MySourceDir
  #define MySourceDir MyRepoRoot + "\.dist\vamptap-" + MyAppVersion + "-windows-x86_64"
#endif
#ifndef MyOutputDir
  #define MyOutputDir MyRepoRoot + "\dist"
#endif
#ifndef MyOutputBase
  #define MyOutputBase "vamptap-" + MyAppVersion + "-windows-x86_64-setup"
#endif

[Setup]
AppId={{8F6C8D1A-2B9E-4F31-9A55-7D2E4B1C6E90}
AppName=Vampire Tap
AppVersion={#MyAppVersion}
AppVerName=Vampire Tap {#MyAppVersion}
AppPublisher=Vampire Tap
AppPublisherURL=https://github.com/Steven-N/vampire-tap
AppSupportURL=https://github.com/Steven-N/vampire-tap/issues
AppUpdatesURL=https://github.com/Steven-N/vampire-tap/releases
DefaultDirName={autopf}\Vampire Tap
DefaultGroupName=Vampire Tap
DisableProgramGroupPage=yes
LicenseFile={#MyRepoRoot}\LICENSE
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#MyOutputDir}
OutputBaseFilename={#MyOutputBase}
SetupIconFile={#MyRepoRoot}\assets\windows\vamptap.ico
UninstallDisplayIcon={app}\share\vamptap\vamptap.ico
UninstallDisplayName=Vampire Tap {#MyAppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ChangesAssociations=yes
ChangesEnvironment=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional icons:"; Flags: unchecked
Name: "assocpcap"; Description: "Associate .pcap, .pcapng, and .cap capture files with Vampire Tap"; GroupDescription: "File associations:"
Name: "addtopath"; Description: "Add Vampire Tap CLI tools (vamptap, tshark, dumpcap, ...) to PATH"; GroupDescription: "Command line:"; Flags: unchecked

[Files]
Source: "{#MySourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#MyRepoRoot}\assets\windows\vamptap.ico"; DestDir: "{app}\share\vamptap"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Vampire Tap"; Filename: "{app}\bin\vamptap.exe"; IconFilename: "{app}\share\vamptap\vamptap.ico"
Name: "{autodesktop}\Vampire Tap"; Filename: "{app}\bin\vamptap.exe"; IconFilename: "{app}\share\vamptap\vamptap.ico"; Tasks: desktopicon

[Registry]
; Capture file associations (HKA writes HKCU for per-user installs, HKLM for all-users installs).
Root: HKA; Subkey: "Software\Classes\VampireTap.Capture"; ValueType: string; ValueName: ""; ValueData: "Network Capture File"; Flags: uninsdeletekey; Tasks: assocpcap
Root: HKA; Subkey: "Software\Classes\VampireTap.Capture\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\share\vamptap\vamptap.ico"""; Tasks: assocpcap
Root: HKA; Subkey: "Software\Classes\VampireTap.Capture\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\bin\vamptap.exe"" ""%1"""; Tasks: assocpcap
Root: HKA; Subkey: "Software\Classes\.pcap"; ValueType: string; ValueName: ""; ValueData: "VampireTap.Capture"; Flags: uninsdeletevalue; Tasks: assocpcap
Root: HKA; Subkey: "Software\Classes\.pcapng"; ValueType: string; ValueName: ""; ValueData: "VampireTap.Capture"; Flags: uninsdeletevalue; Tasks: assocpcap
Root: HKA; Subkey: "Software\Classes\.cap"; ValueType: string; ValueName: ""; ValueData: "VampireTap.Capture"; Flags: uninsdeletevalue; Tasks: assocpcap

[Run]
Filename: "{app}\bin\vamptap.exe"; Description: "Launch Vampire Tap"; Flags: nowait postinstall skipifsilent

[Code]
function EnvRootKey: Integer;
begin
  if IsAdminInstallMode then
    Result := HKEY_LOCAL_MACHINE
  else
    Result := HKEY_CURRENT_USER;
end;

function EnvSubKey: string;
begin
  if IsAdminInstallMode then
    Result := 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
  else
    Result := 'Environment';
end;

function NormDir(const S: string): string;
begin
  Result := Lowercase(Trim(S));
  while (Length(Result) > 3) and (Result[Length(Result)] = '\') do
    Delete(Result, Length(Result), 1);
end;

procedure EnvAddPath(const Dir: string);
var
  Paths, Piece, Target, Remaining: string;
  P: Integer;
begin
  if not RegQueryStringValue(EnvRootKey, EnvSubKey, 'Path', Paths) then
    Paths := '';

  Target := NormDir(Dir);
  Remaining := Paths;
  while Remaining <> '' do
  begin
    P := Pos(';', Remaining);
    if P > 0 then
    begin
      Piece := Copy(Remaining, 1, P - 1);
      Delete(Remaining, 1, P);
    end
    else
    begin
      Piece := Remaining;
      Remaining := '';
    end;
    if NormDir(Piece) = Target then
      Exit;
  end;

  if (Paths <> '') and (Paths[Length(Paths)] <> ';') then
    Paths := Paths + ';';
  Paths := Paths + Dir;
  RegWriteExpandStringValue(EnvRootKey, EnvSubKey, 'Path', Paths);
end;

procedure EnvRemovePath(const Dir: string);
var
  Paths, Piece, Target, Remaining, Updated: string;
  P: Integer;
  Changed: Boolean;
begin
  if not RegQueryStringValue(EnvRootKey, EnvSubKey, 'Path', Paths) then
    Exit;

  Target := NormDir(Dir);
  Remaining := Paths;
  Updated := '';
  Changed := False;
  while Remaining <> '' do
  begin
    P := Pos(';', Remaining);
    if P > 0 then
    begin
      Piece := Copy(Remaining, 1, P - 1);
      Delete(Remaining, 1, P);
    end
    else
    begin
      Piece := Remaining;
      Remaining := '';
    end;
    if Trim(Piece) = '' then
      Continue;
    if NormDir(Piece) = Target then
      Changed := True
    else
    begin
      if Updated <> '' then
        Updated := Updated + ';';
      Updated := Updated + Piece;
    end;
  end;

  if Changed then
    RegWriteExpandStringValue(EnvRootKey, EnvSubKey, 'Path', Updated);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    EnvAddPath(ExpandConstant('{app}\bin'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    EnvRemovePath(ExpandConstant('{app}\bin'));
end;
