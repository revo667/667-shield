; Build with Inno Setup 6.3+ after staging the release in dist/shield667.
[Setup]
AppId=667Shield.Desktop
AppName=667 Shield
AppVersion=0.1.0
VersionInfoVersion=0.1.0.0
VersionInfoProductVersion=0.1.0.0
VersionInfoProductTextVersion=0.1.0
VersionInfoProductName=667 Shield
DefaultDirName={commonpf64}\667 Shield
UsePreviousAppDir=no
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=667-Shield-Setup
SetupIconFile=..\assets\Shield.ico
UninstallDisplayIcon={app}\667 Shield.exe
WizardStyle=modern
Compression=lzma2
SolidCompression=yes
CloseApplications=yes
RestartApplications=no
SetupLogging=yes

[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"

[Files]
Source: "..\dist\shield667\667 Shield.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\shield667\shield667.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\shield667\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\shield667\vendor\*"; DestDir: "{app}\vendor"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{commonprograms}\667 Shield"; Filename: "{app}\667 Shield.exe"; WorkingDir: "{app}"
Name: "{commondesktop}\667 Shield"; Filename: "{app}\667 Shield.exe"; WorkingDir: "{app}"

[Run]
Filename: "{app}\667 Shield.exe"; WorkingDir: "{app}"; Description: "667 Shield uygulamasını aç"; Flags: postinstall nowait runasoriginaluser skipifsilent

[Code]
const
  ResidentName = '667 Shield';

function Scheduler: Variant;
begin
  Result := CreateOleObject('Schedule.Service');
  Result.Connect();
end;

{ Stop the scheduler's instance, never a PID read from a user-writable file. }
procedure StopResident;
var
  Service, Folder, Tasks, Job, Instances: Variant;
  I, Attempt: Integer;
begin
  Service := Scheduler;
  Folder := Service.GetFolder('\');
  Tasks := Folder.GetTasks(1); { include hidden tasks }
  for I := 1 to Tasks.Count do begin
    Job := Tasks.Item(I);
    if CompareText(Job.Name, ResidentName) = 0 then begin
      Job.Enabled := False;
      Instances := Job.GetInstances(0);
      if Instances.Count > 0 then Job.Stop(0);
      for Attempt := 1 to 50 do begin
        Instances := Job.GetInstances(0);
        if Instances.Count = 0 then Break;
        Sleep(100);
      end;
      if Instances.Count > 0 then
        RaiseException('Arka plan görevi hâlâ çalışıyor.');
      Folder.DeleteTask(ResidentName, 0);
      Exit;
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  { /DIR must never point the elevated logon task at a user-writable folder. }
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{commonpf64}\667 Shield')) <> 0 then begin
    Result := '667 Shield yalnızca Program Files içine kurulabilir.';
    Exit;
  end;
  try
    StopResident;
  except
    Result := 'Önceki görev durdurulamadı. ' + GetExceptionMessage;
  end;
end;

procedure InstallResident;
var
  Tool, Args: String;
  Code: Integer;
begin
  Tool := ExpandConstant('{sys}\schtasks.exe');
  { The task runs as the interactive account that approved installation.
    Preserve the inner quotes around the path with spaces. }
  Args := '/Create /TN "667 Shield" /SC ONLOGON /RL HIGHEST /IT /TR "\"' +
    ExpandConstant('{app}\shield667.exe') + '\" run --resident"';
  Log('Registering task: ' + Args);
  if not Exec(Tool, Args, ExpandConstant('{sys}'), SW_HIDE, ewWaitUntilTerminated, Code)
     or (Code <> 0) then
    RaiseException(Format('Başlangıç görevi oluşturulamadı (%d).', [Code]));
  if not Exec(Tool, '/Run /TN "667 Shield"', ExpandConstant('{sys}'),
              SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
    RaiseException(Format('Başlangıç görevi çalıştırılamadı (%d).', [Code]));
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    InstallResident;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Code: Integer;
begin
  if CurUninstallStep = usUninstall then begin
    StopResident;
    if not Exec(ExpandConstant('{app}\shield667.exe'), 'uninstall --task-stopped',
                ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, Code)
       or (Code <> 0) then
      RaiseException('Denetim ayarları geri yüklenemedi. 667 Shield uygulamasını kapatıp yeniden deneyin.');
  end;
end;
