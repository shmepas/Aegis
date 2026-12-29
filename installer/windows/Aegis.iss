#define AppName "Aegis"
#define AppPublisher "Aegis Project"
#define AppExeName "Aegis.exe"
#ifndef AppVersion
  #define AppVersion "0.3.4-preview"
#endif
#ifndef AppStageDir
  #define AppStageDir "..\..\release\Aegis-Windows-0.2.2-preview"
#endif

[Setup]
AppId={{5F167D04-D2AA-4FC7-A7CD-1FC633A9AD12}
AppName={#AppName} — предварительная версия
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\Aegis
DefaultGroupName=Aegis
DisableProgramGroupPage=no
OutputDir=..\..\release
OutputBaseFilename=Aegis-Setup-{#AppVersion}-Inno-TEST-VM
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\..\assets\icons\aegis.ico
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\{#AppExeName}
SetupLogging=yes

[Tasks]
Name: "desktopicon"; Description: "Создать ярлык на рабочем столе"; GroupDescription: "Ярлыки:"

[Files]
Source: "{#AppStageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Aegis"; Filename: "{app}\{#AppExeName}"; IconFilename: "{app}\icons\aegis.ico"
Name: "{autodesktop}\Aegis"; Filename: "{app}\{#AppExeName}"; IconFilename: "{app}\icons\aegis.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExeName}"; Description: "Запустить Aegis"; Flags: postinstall nowait skipifsilent

