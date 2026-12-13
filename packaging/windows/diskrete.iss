; Diskrete Windows Installer (Inno Setup 6.6+)
; Builds a per-user x64 installer with light/dark theme support and zero admin UAC prompt.

#ifndef MyAppVersion
  #define MyAppVersion "0.3.3"
#endif
#ifndef MyAppNumericVersion
  #define MyAppNumericVersion "0.3.3.0"
#endif
#ifndef DesktopExe
  #define DesktopExe "..\..\src-tauri\target\release\diskrete-desktop.exe"
#endif
#ifndef DaemonExe
  #define DaemonExe "..\..\target\release\diskreted.exe"
#endif
#ifndef CtlExe
  #define CtlExe "..\..\target\release\diskrete-ctl.exe"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\dist-win"
#endif

[Setup]
AppId={{B4E7F1C2-8D3A-4F6B-9E21-7C5A8D9F0E32}
AppName=Diskrete
AppVersion={#MyAppVersion}
AppVerName=Diskrete {#MyAppVersion}
AppPublisher=Diskrete Contributors
AppPublisherURL=https://github.com/Rixifer/Diskrete
AppSupportURL=https://github.com/Rixifer/Diskrete/issues
AppUpdatesURL=https://github.com/Rixifer/Diskrete/releases
VersionInfoVersion={#MyAppNumericVersion}
VersionInfoProductName=Diskrete
VersionInfoProductVersion={#MyAppVersion}
VersionInfoDescription=Diskrete Setup
DefaultDirName={autopf}\Diskrete
DefaultGroupName=Diskrete
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
OutputBaseFilename=Diskrete_{#MyAppVersion}_x64-setup
SetupIconFile=..\..\src-tauri\icons\icon.ico
UninstallDisplayIcon={app}\diskrete-desktop.exe
UninstallDisplayName=Diskrete
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern dynamic
WizardImageFile=wizard-sidebar-light.png
WizardImageFileDynamicDark=wizard-sidebar-dark.png
WizardSmallImageFile=wizard-small.png
WizardSmallImageFileDynamicDark=wizard-small.png
WizardImageStretch=yes
ChangesAssociations=yes
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "torrentassoc"; Description: "Associate .torrent files with Diskrete"; GroupDescription: "File associations:"
Name: "magnetassoc"; Description: "Handle magnet: links with Diskrete"; GroupDescription: "File associations:"

[Files]
Source: "{#DesktopExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#DaemonExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#CtlExe}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Diskrete"; Filename: "{app}\diskrete-desktop.exe"
Name: "{autodesktop}\Diskrete"; Filename: "{app}\diskrete-desktop.exe"; Tasks: desktopicon

[Registry]
; .torrent file association (writes under HKCU when PrivilegesRequired=lowest).
Root: HKA; Subkey: "Software\Classes\.torrent"; ValueType: string; ValueName: ""; ValueData: "Diskrete.Torrent"; Tasks: torrentassoc; Flags: uninsdeletevalue
Root: HKA; Subkey: "Software\Classes\Diskrete.Torrent"; ValueType: string; ValueName: ""; ValueData: "BitTorrent Metainfo File"; Tasks: torrentassoc; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\Diskrete.Torrent\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\diskrete-desktop.exe"",0"; Tasks: torrentassoc
Root: HKA; Subkey: "Software\Classes\Diskrete.Torrent\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\diskrete-desktop.exe"" ""%1"""; Tasks: torrentassoc

; magnet: URI scheme association.
Root: HKA; Subkey: "Software\Classes\magnet"; ValueType: string; ValueName: ""; ValueData: "URL:Magnet Protocol"; Tasks: magnetassoc; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\magnet"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""; Tasks: magnetassoc
Root: HKA; Subkey: "Software\Classes\magnet\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\diskrete-desktop.exe"",0"; Tasks: magnetassoc
Root: HKA; Subkey: "Software\Classes\magnet\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\diskrete-desktop.exe"" ""%1"""; Tasks: magnetassoc

[Run]
Filename: "{app}\diskrete-desktop.exe"; Description: "{cm:LaunchProgram,Diskrete}"; Flags: nowait postinstall skipifsilent
Filename: "{app}\diskrete-desktop.exe"; Flags: nowait skipifnotsilent; Check: ShouldAutoRelaunch

[Code]
const
  WebView2ClientSubkey = 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}';

function HasWebView2Version(RootKey: Integer): Boolean;
var
  Ver: String;
begin
  Result := RegQueryStringValue(RootKey, WebView2ClientSubkey, 'pv', Ver) and (Trim(Ver) <> '');
end;

function IsWebView2Installed(): Boolean;
begin
  Result := HasWebView2Version(HKLM32) or HasWebView2Version(HKCU);
  if (not Result) and IsWin64 then
    Result := HasWebView2Version(HKLM64);
end;

function InitializeSetup(): Boolean;
begin
  Result := True;
  if (not WizardSilent) and (not IsWebView2Installed()) then
  begin
    if MsgBox(
      'Microsoft Edge WebView2 Runtime was not detected on this system. ' +
      'Diskrete requires WebView2 Runtime to display its desktop interface.' + #13#10 + #13#10 +
      'Continue installing Diskrete anyway?',
      mbConfirmation,
      MB_YESNO
    ) = IDNO then
    begin
      Result := False;
    end;
  end;
end;

procedure StopRunningDiskrete(const AppDir: String);
var
  ResultCode: Integer;
  CtlPath: String;
begin
  CtlPath := AddBackslash(AppDir) + 'diskrete-ctl.exe';
  if FileExists(CtlPath) then
  begin
    Exec(CtlPath, 'shutdown', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;
  Exec('taskkill.exe', '/IM diskrete-desktop.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(300);
  Exec('taskkill.exe', '/F /IM diskrete-desktop.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM diskreted.exe /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  InstallDir: String;
begin
  Result := '';
  InstallDir := WizardDirValue;
  if FileExists(AddBackslash(InstallDir) + 'diskrete-desktop.exe') or
     FileExists(AddBackslash(InstallDir) + 'diskreted.exe') then
  begin
    StopRunningDiskrete(InstallDir);
  end;
end;

function InitializeUninstall(): Boolean;
begin
  StopRunningDiskrete(ExpandConstant('{app}'));
  Result := True;
end;

function ShouldAutoRelaunch(): Boolean;
begin
  Result := ExpandConstant('{param:LAUNCHAFTER|0}') = '1';
end;
