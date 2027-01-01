; ==========================================================================
; 【免责声明】本项目仅限在拥有或已获明确授权的网络和设备上使用。
; 在适用法律允许的最大范围内，安装、使用本软件、本项目源代码或衍生作品所产生的
; 一切风险、损失与后果，均由使用者自行承担，与本项目作者、贡献者、维护者及
; 分发者无关。完整条款见 LICENSE-EULA.txt 与 DISCLAIMER.md。
; ==========================================================================
#define MyAppName "限速控制台"
#define MyAppVersion "1.5.0"
#define MyAppExeName "EvilLimiter.exe"

[Setup]
AppId={{D4A7782B-2D1B-4D64-87AD-E79AD7EF5E4A}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher=WRLAS
AppPublisherURL=https://github.com/WRLAS/arpxs
DefaultDirName={autopf}\EvilLimiter
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
OutputDir=dist
OutputBaseFilename=EvilLimiter-{#MyAppVersion}-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupIconFile=assets\app.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
CloseApplications=yes
RestartApplications=no
SetupLogging=yes
LicenseFile=LICENSE-EULA.txt
VersionInfoVersion=1.5.0.0
VersionInfoProductName={#MyAppName}
VersionInfoDescription={#MyAppName} 安装程序

[Languages]
Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"

[Files]
Source: "dist\EvilLimiter.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "LICENSE-EULA.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "DISCLAIMER.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "licenses\SCAPY-GPL-2.0.txt"; DestDir: "{app}\licenses"; Flags: ignoreversion

[Icons]
Name: "{autodesktop}\限速控制台"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\{#MyAppExeName}"; Comment: "局域网设备限速控制台"
Name: "{autoprograms}\限速控制台"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; IconFilename: "{app}\{#MyAppExeName}"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "启动限速控制台"; Flags: nowait postinstall skipifsilent

[Code]
function WebView2Ready(): Boolean;
var
  Version: String;
begin
  Result :=
    (RegQueryStringValue(HKLM32, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Version) and (Version <> '')) or
    (RegQueryStringValue(HKLM64, 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Version) and (Version <> '')) or
    (RegQueryStringValue(HKCU, 'Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}', 'pv', Version) and (Version <> ''));
end;

procedure InstallWebView2IfNeeded();
var
  ResultCode: Integer;
begin
  if WebView2Ready() then Exit;
  try
    DownloadTemporaryFile(
      'https://msedge.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/63f5c9e2-3ccf-47c3-88cc-36a62477a1c5/MicrosoftEdgeWebview2Setup.exe',
      'MicrosoftEdgeWebview2Setup.exe',
      '63E5BF691A7EF836950A28AB98DCA63A0572BDADABE15A69588E61CF7F1812A1', nil);
    if not ShellExec('open', ExpandConstant('{tmp}\MicrosoftEdgeWebview2Setup.exe'), '/silent /install', '',
                     SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) or not WebView2Ready() then
      MsgBox('WebView2 运行时自动安装失败。请检查网络后重新运行安装包，或从 https://developer.microsoft.com/microsoft-edge/webview2/ 手动安装。', mbError, MB_OK);
  except
    MsgBox('WebView2 下载或校验失败。请检查网络后重新运行安装包。', mbError, MB_OK);
  end;
end;

function NpcapReady(): Boolean;
begin
  Result := FileExists(ExpandConstant('{sys}\Npcap\wpcap.dll')) or
            FileExists(ExpandConstant('{sys}\wpcap.dll'));
end;

procedure InstallNpcapIfNeeded();
var
  ResultCode: Integer;
begin
  if NpcapReady() then Exit;
  if MsgBox('检测到尚未安装 Npcap。限速控制台需要它来收发网络数据包。' + #13#10#13#10 +
            '是否现在下载并打开 Npcap 官方安装程序？', mbConfirmation, MB_YESNO) <> IDYES then Exit;
  try
    DownloadTemporaryFile('https://npcap.com/dist/npcap-1.90.exe', 'npcap-1.90.exe',
      '682B57E1C05EF375931975C9D6DED40888F4BFDF9F4B11571E654F962F1199B6', nil);
    if not ShellExec('open', ExpandConstant('{tmp}\npcap-1.90.exe'), '/winpcap_mode=yes', '',
                     SW_SHOWNORMAL, ewWaitUntilTerminated, ResultCode) then
      MsgBox('无法启动 Npcap 安装程序，请在安装完成后从 https://npcap.com 手动安装。', mbError, MB_OK);
  except
    MsgBox('下载或校验 Npcap 失败。请从 https://npcap.com 手动下载并安装。', mbError, MB_OK);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    InstallWebView2IfNeeded();
    InstallNpcapIfNeeded();
  end;
end;
