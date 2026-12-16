param(
    [Parameter(Mandatory)][ValidateSet('Enable','Disable','Start','Secure')][string]$Mode,
    [string]$PythonPath,
    [string]$OwnerSid,
    [int]$ExpectedProcessId = 0
)
# Run in Windows PowerShell 5.1. The elevated installer never runs the web server.
$ErrorActionPreference = 'Stop'
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = ([Security.Principal.WindowsPrincipal]::new($me)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$hash = [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($PSScriptRoot.ToLowerInvariant()))
$scope = ([BitConverter]::ToString($hash) -replace '-','').ToLowerInvariant().Substring(0,24)
$drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($PSScriptRoot))
$private = Join-Path $drive.RootDirectory.FullName "ShiwenPrivate-$scope"
$active = Join-Path $private 'active'
$name = "Shiwen-Isolated-$scope"
$monitorName = "Shiwen-Network-$scope"
$login = 'sw_' + $scope.Substring(0,12)
$source = 'Shiwen.Isolated'
if (!$OwnerSid) { $OwnerSid = $me.User.Value }
if ($me.User.Value -ne $OwnerSid) { throw '请使用资料库所属的同一 Windows 账户确认 UAC。' }
if ($Mode -eq 'Start' -and !(Test-Path -LiteralPath $active)) {
    if ($admin) { throw '请在非管理员窗口使用手动启动。' }
    & python -E -s -B (Join-Path $PSScriptRoot 'server.py')
    exit $LASTEXITCODE
}
if (!$PythonPath) {
    $PythonPath = Get-ChildItem 'HKLM:\SOFTWARE\Python\PythonCore' -ErrorAction SilentlyContinue |
        Where-Object { $_.PSChildName -match '^\d+\.\d+$' } | Sort-Object { [version]$_.PSChildName } -Descending |
        ForEach-Object { (Get-ItemProperty -LiteralPath "$($_.PSPath)\InstallPath" -ErrorAction SilentlyContinue).ExecutablePath } |
        Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1
}
if (!$admin) {
    $arguments = @('-NoProfile','-ExecutionPolicy','RemoteSigned','-File',('"{0}"' -f $PSCommandPath),
        '-Mode',$Mode,'-OwnerSid',$OwnerSid,'-ExpectedProcessId',$ExpectedProcessId)
    if ($PythonPath) { $arguments += @('-PythonPath',('"{0}"' -f $PythonPath)) }
    $child = Start-Process "$PSHOME\powershell.exe" -Verb RunAs -WindowStyle Hidden -ArgumentList $arguments -Wait -PassThru
    if ($child.ExitCode -ne 0) {
        if (($child.ExitCode -eq 28 -or $child.ExitCode -ge 100000000) -and $ExpectedProcessId -and !(Test-Path -LiteralPath $active)) {
            # The previous interactive server must never inherit the installer's elevation.
            $exe = Join-Path (Split-Path $PythonPath) 'pythonw.exe'
            Start-Process -FilePath $exe -ArgumentList '-B','server.py' -WorkingDirectory $PSScriptRoot -WindowStyle Hidden
        }
        $reasons = @{
            10='请确认当前用户、NTFS 资料盘、剩余空间和全局 Python 安装。'
            11='发现同名任务、用户或部署目录冲突，请先检查。'
            12='请关闭手动启动的拾闻，等待访问结束后重试。'
            13='未能建立独立的本机标准账户。'
            14='无法安全设置目录权限，请检查目录链接、加密文件和权限。'
            15='无法读取原 Windows 用户的加密设置。'
            16='无法以专用账户启动配置验证，请检查 Python 安装范围。'
            17='无法注册受限开机任务。'
            18='新任务未通过启动检查，请核对运行环境。'
            19='回退未完全成功，请检查本机任务和权限。'
            21='专用账户未通过读写和禁止执行检查。'
            22='专用账户无法核对 Tailscale 私有 HTTPS，请检查无人值守模式。'
            23='目标配置已存在，已拒绝覆盖。'
            24='无法使用专用账户重新加密验证。'
            25='任务无法找到专户的加密配置。'
            26='任务无法解密专户配置。'
            28='隔离启动失败，已尝试恢复原手动服务。'
            29='无法核实拾闻专户或设置登录限制，请检查本机账户和 Windows 安全策略。'
            32='当前私网入口和已保存的授权域名不匹配，或 HTTPS 未就绪。'
            33='状态任务暂未读到 Tailscale 网络。'
        }
        Write-Host "操作失败 $($child.ExitCode) $($reasons[$child.ExitCode])" -ForegroundColor Red
        exit $child.ExitCode
    }
    Write-Host $(if ($Mode -eq 'Secure') { '已核实专户的密码要求、批处理权限和远程登录限制。' }
        elseif ($Mode -eq 'Disable') { '已关闭开机启动，当前进程不受影响。' } else { '拾闻隔离服务已启动。' })
    exit 0
}

function New-ShiwenRule($Sid, $Rights, $Inheritance='ContainerInherit,ObjectInherit', $Propagation='None', $Type='Allow') {
    [Security.AccessControl.FileSystemAccessRule]::new($Sid, $Rights, $Inheritance, $Propagation, $Type)
}
function Set-ShiwenAcl($Item, [string]$Kind) {
    if ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected link' }
    $acl = Get-Acl -LiteralPath $Item.FullName
    if ($Kind -eq 'Child' -and !$acl.AreAccessRulesProtected) { return }
    $undo[$Item.FullName] = $acl.GetSecurityDescriptorSddlForm('Access')
    if ($Kind -eq 'Code') {
        # Only the newly created SID is denied writes. Keep the developer's existing permissions.
        $acl.AddAccessRule((New-ShiwenRule $worker 'Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership' 'ContainerInherit,ObjectInherit' None Deny))
        $acl.AddAccessRule((New-ShiwenRule $worker ReadAndExecute None))
    } elseif ($Kind -eq 'Runtime') {
        if ($Item.PSIsContainer) { $acl.AddAccessRule((New-ShiwenRule $worker ReadAndExecute)) }
        else { $acl.AddAccessRule((New-ShiwenRule $worker Read None)) }
    } else {
        if ($Kind -ne 'Child') {
            $acl.SetAccessRuleProtection($true,$false)
            foreach ($id in @($OwnerSid,'S-1-5-18','S-1-5-32-544')) {
                $acl.AddAccessRule((New-ShiwenRule ([Security.Principal.SecurityIdentifier]::new($id)) FullControl))
            }
        }
        if ($Kind -eq 'Private') {
            $acl.AddAccessRule((New-ShiwenRule $worker ReadAndExecute))
        } elseif ($Item.PSIsContainer) {
            $acl.AddAccessRule((New-ShiwenRule $worker Modify))
            $acl.AddAccessRule((New-ShiwenRule $worker ExecuteFile ObjectInherit InheritOnly Deny))
        } else {
            $acl.AddAccessRule((New-ShiwenRule $worker Modify None))
            $acl.AddAccessRule((New-ShiwenRule $worker ExecuteFile None None Deny))
        }
    }
    Set-Acl -LiteralPath $Item.FullName -AclObject $acl
}
function Get-ShiwenListener {
    @(Get-NetTCPConnection -State Listen -LocalPort 8765,8766 -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty OwningProcess -Unique)
}
function Set-ShiwenLogonPolicy([ValidateSet('Install','Secure','Rollback')]$Operation) {
    # Assign individual rights to this installation's SID only. Never replace a policy list.
    if (!('ShiwenLogon' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Security.Principal;
using System.Runtime.InteropServices;
public static class ShiwenLogon {
    [StructLayout(LayoutKind.Sequential)] struct ObjectAttributes {
        public int size; public IntPtr root, name; public int flags; public IntPtr sd, qos;
    }
    [StructLayout(LayoutKind.Sequential)] struct Right {
        public ushort length, max; [MarshalAs(UnmanagedType.LPWStr)] public string text;
    }
    [DllImport("advapi32")] static extern uint LsaOpenPolicy(IntPtr system, ref ObjectAttributes attr, uint access, out IntPtr handle);
    [DllImport("advapi32")] static extern uint LsaClose(IntPtr handle);
    [DllImport("advapi32")] static extern uint LsaAddAccountRights(IntPtr h, byte[] sid, [In] Right[] r, uint count);
    [DllImport("advapi32")] static extern uint LsaRemoveAccountRights(IntPtr h, byte[] sid, byte all, [In] Right[] r, uint count);
    [DllImport("advapi32")] static extern uint LsaEnumerateAccountRights(IntPtr h, byte[] sid, out IntPtr buffer, out uint count);
    [DllImport("advapi32")] static extern uint LsaFreeMemory(IntPtr buffer);
    static readonly string[] Policy = { "SeDenyRemoteInteractiveLogonRight", "SeDenyNetworkLogonRight", "SeBatchLogonRight" };
    static bool Verified(IntPtr h, byte[] sid) {
        IntPtr buffer; uint count;
        if (LsaEnumerateAccountRights(h,sid,out buffer,out count)!=0) return false;
        try {
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i=0;i<count;i++) {
                // LSA_UNICODE_STRING is counted, not necessarily null-terminated.
                var item = IntPtr.Add(buffer,i*Marshal.SizeOf(typeof(Right)));
                names.Add(Marshal.PtrToStringUni(Marshal.ReadIntPtr(item,IntPtr.Size), Marshal.ReadInt16(item)/2));
            }
            return names.IsSupersetOf(Policy) && !names.Contains("SeDenyBatchLogonRight");
        } finally { LsaFreeMemory(buffer); }
    }
    public static void Set(SecurityIdentifier user, string operation) {
        var sid = new byte[user.BinaryLength]; user.GetBinaryForm(sid, 0);
        var attr = new ObjectAttributes(); attr.size = Marshal.SizeOf(attr);
        // Existing accounts receive only the two denials. Batch logon is granted at creation.
        var rights = new Right[operation=="Secure" ? 2 : Policy.Length];
        for (int i=0;i<rights.Length;i++) {
            rights[i].text=Policy[i];
            rights[i].length=(ushort)(2 * Policy[i].Length);
            rights[i].max=(ushort)(rights[i].length+2);
        }
        IntPtr h;
        if (LsaOpenPolicy(IntPtr.Zero,ref attr,0x810,out h)!=0) throw new UnauthorizedAccessException();
        try {
            if (operation=="Rollback") {
                LsaRemoveAccountRights(h,sid,0,rights,(uint)rights.Length);
            } else if (!Verified(h,sid)) {
                if (LsaAddAccountRights(h,sid,rights,(uint)rights.Length)!=0 || !Verified(h,sid))
                    throw new UnauthorizedAccessException();
            }
        } finally { LsaClose(h); }
    }
}
'@
    }
    if ($worker.Value -eq $OwnerSid) { throw 'Incorrect worker identity' }
    [ShiwenLogon]::Set($worker,$Operation)
    if ($Operation -eq 'Rollback') { return }
    $user = Get-LocalUser -SID $worker
    if (!$user.PasswordRequired) {
        & "$env:SystemRoot\System32\net.exe" user $login /passwordreq:yes | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Cannot require a password' }
    }
    $checked = Get-LocalUser -SID $worker
    if (!$checked.PasswordRequired -or !$checked.PasswordLastSet -or $checked.PasswordLastSet -ne $user.PasswordLastSet) {
        throw 'Password policy verification failed'
    }
}
function Test-ShiwenReady {
    for ($i = 0; $i -lt 15; $i++) {
        Start-Sleep -Seconds 1
        if ($created -and $folder.GetTask($name).State -ne 4) { return $false }
        try {
            $client = New-Object Net.WebClient
            $client.Proxy = $null
            try { $status = $client.DownloadString('http://127.0.0.1:8765/api/security') | ConvertFrom-Json }
            finally { $client.Dispose() }
            if ($status.error -or ($status.enabled -and !$status.httpsReady)) { continue }
            $p = Get-CimInstance Win32_Process -Filter "ProcessId=$((Get-ShiwenListener | Select-Object -First 1))"
            if (!$p -or (Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid).Sid -ne $worker.Value) { continue }
            return $true
        } catch { continue }
    }
    return $false
}

$stage = 10
$undo = [ordered]@{}
try {
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $folder = $scheduler.GetFolder('\')
    $tasks = $folder.GetTasks(1)
    $old = $tasks | Where-Object { $_.Name -eq "Shiwen-Web-$OwnerSid" -and $_.Definition.RegistrationInfo.Source -eq 'Shiwen.Autostart' -and $_.Definition.Actions.Item(1).WorkingDirectory -eq $PSScriptRoot }
    $task = $tasks | Where-Object Name -eq $name
    $monitor = $tasks | Where-Object Name -eq $monitorName
    $stage = 11
    if ($task) {
        if ($task.Definition.RegistrationInfo.Source -ne $source -or
            $monitor.Definition.RegistrationInfo.Source -ne $source -or !(Test-Path -LiteralPath $active)) { throw 'Task conflict' }
        if ($Mode -eq 'Disable') { $task.Enabled = $false; $monitor.Enabled = $false; exit 0 }
        $stage = 29
        $user = Get-LocalUser -Name $login
        $worker = $user.SID
        $principal = $task.Definition.Principal.UserId
        if ($principal -ne $worker.Value) {
            $principal = ([Security.Principal.NTAccount]::new($principal)).Translate([Security.Principal.SecurityIdentifier]).Value
        }
        $action = $task.Definition.Actions.Item(1)
        if ($user.Description -ne $source -or [IO.File]::ReadAllText($active) -ne "$OwnerSid $($worker.Value)" -or
            $principal -ne $worker.Value -or
            $action.WorkingDirectory -ne $PSScriptRoot -or $action.Arguments -ne '-E -s -B isolated.py') {
            throw 'Task identity mismatch'
        }
        Set-ShiwenLogonPolicy Secure
        if ($Mode -eq 'Secure') { exit 0 }
        $stage = 18
        $wasEnabled = $task.Enabled
        $watchEnabled = $monitor.Enabled
        $monitor.Enabled = $true
        $task.Enabled = $true
        try {
            if ($monitor.State -ne 4) { $null = $monitor.Run($null) }
            if ($task.State -ne 4) { $null = $task.Run($null) }
            $ok = Test-ShiwenReady
            if (!$ok) { throw 'Not ready' }
        } finally {
            if (($Mode -eq 'Start' -or !$ok) -and !$wasEnabled) { $task.Enabled = $false }
            if (($Mode -eq 'Start' -or !$ok) -and !$watchEnabled) { $monitor.Enabled = $false }
        }
        exit 0
    }
    if ($Mode -eq 'Disable') {
        if ($old) { $old.Enabled = $false }
        exit 0
    }
    if ($Mode -ne 'Enable' -or $monitor -or (Test-Path -LiteralPath $private) -or (Get-LocalUser -Name $login -ErrorAction SilentlyContinue)) { throw 'Conflict' }
    $stage = 10
    if ($drive.DriveFormat -ne 'NTFS' -or $drive.DriveType -ne 'Fixed' -or
        $drive.AvailableFreeSpace -lt ($drive.TotalSize / 10 + 8MB) -or
        !$PythonPath -or !(Test-Path -LiteralPath $PythonPath -PathType Leaf) -or
        !(Test-Path -LiteralPath (Join-Path $PSScriptRoot 'isolated.py'))) { throw 'Preflight' }
    $stage = 12
    $running = @(Get-ShiwenListener)
    if ($running.Count) {
        if ($running.Count -ne 1) { throw 'Port conflict' }
        $current = Get-CimInstance Win32_Process -Filter "ProcessId=$($running[0])"
        if ($old -and $old.State -eq 4 -and $old.Definition.Actions.Item(1).WorkingDirectory -eq $PSScriptRoot -and
            $current.ExecutablePath -eq $old.Definition.Actions.Item(1).Path -and
            $current.CommandLine.Contains((Join-Path $PSScriptRoot 'server.py'))) {
            $stopOld = $true
        } elseif ($ExpectedProcessId -and $running[0] -eq $ExpectedProcessId -and
            $current.ExecutablePath -eq (Join-Path (Split-Path $PythonPath) 'pythonw.exe') -and
            $current.CommandLine -match ' -B server\.py\s*$' -and
            (Invoke-CimMethod -InputObject $current -MethodName GetOwnerSid).Sid -eq $OwnerSid) {
            $manual = Get-Process -Id $ExpectedProcessId
        } else { throw 'Close the running service' }
    }
    $stage = 13
    $bytes = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $secret = ConvertTo-SecureString ([Convert]::ToBase64String($bytes) + 'q1@X') -AsPlainText -Force
    [Array]::Clear($bytes,0,$bytes.Length)
    $rng.Dispose()
    $newUser = New-LocalUser -Name $login -Description $source -Password $secret -PasswordNeverExpires -UserMayNotChangePassword
    $worker = $newUser.SID
    $users = Get-LocalGroup -SID 'S-1-5-32-545'
    if (!(Get-LocalGroupMember -Group $users | Where-Object { $_.SID -eq $worker })) {
        Add-LocalGroupMember -Group $users -Member $newUser
    }
    $stage = 29
    $installRights = $true
    Set-ShiwenLogonPolicy Install
    $stage = 14
    $privateDir = New-Item -ItemType Directory -Path $private
    Set-ShiwenAcl $privateDir Private
    $state = New-Item -ItemType Directory -Path (Join-Path $private 'state')
    Set-ShiwenAcl $state Data
    foreach ($sub in 'demo-vault','demo-vault-backups','demo-vault-restored') {
        $dir = Join-Path $PSScriptRoot $sub
        if (!(Test-Path -LiteralPath $dir)) { $null = New-Item -ItemType Directory -Path $dir }
        $root = Get-Item -LiteralPath $dir -Force
        Set-ShiwenAcl $root Data
        $queue = [Collections.Generic.Queue[string]]::new()
        $queue.Enqueue($dir)
        while ($queue.Count) {
            foreach ($child in Get-ChildItem -LiteralPath $queue.Dequeue() -Force) {
                Set-ShiwenAcl $child Child
                if ($child.PSIsContainer) { $queue.Enqueue($child.FullName) }
            }
        }
    }
    Set-ShiwenAcl (Get-Item -LiteralPath $PSScriptRoot) Code
    # Private checkouts may have no inherited Users read permission.
    foreach ($file in 'dist','server.py','isolated.py','library.py','security.py','settings.py',
             'network_policy.py','tailnet_state.py','disk_guard.py','catalog.py','vault_backup.py','sample-items.json') {
        Set-ShiwenAcl (Get-Item -LiteralPath (Join-Path $PSScriptRoot $file)) Runtime
    }
    $stage = 15
    Add-Type -AssemblyName System.Security
    $legacy = Join-Path $env:LOCALAPPDATA "Shiwen\$scope\security.dat"
    if (Test-Path -LiteralPath $legacy) {
        $original = [IO.File]::ReadAllText($legacy)
        $config = [Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($original),$null,'CurrentUser')
    } else {
        $config = [Text.Encoding]::UTF8.GetBytes('{}')
    }
    $stage = 16
    $psi = [Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $PythonPath
    $psi.WorkingDirectory = $PSScriptRoot
    $psi.Arguments = '-E -s -B isolated.py --prepare'
    $psi.UserName = $login
    $psi.Domain = $env:COMPUTERNAME
    $psi.Password = $secret
    $psi.LoadUserProfile = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $probe = [Diagnostics.Process]::Start($psi)
    try {
        $probe.StandardInput.WriteLine([Convert]::ToBase64String($config))
        $probe.StandardInput.Close()
        if (!$probe.WaitForExit(60000)) { $probe.Kill(); throw 'Timeout' }
        if ($probe.ExitCode -ne 0) {
            if ($probe.ExitCode -in 21,22,23,24) { $stage = $probe.ExitCode }
            throw 'Credential transfer failed'
        }
    } finally { [Array]::Clear($config,0,$config.Length); $probe.Dispose() }

    $stage = 17
    $definition = $scheduler.NewTask(0)
    $definition.RegistrationInfo.Source = $source
    $definition.RegistrationInfo.Description = '拾闻 · 专用非管理员账号，受限代码目录与数据目录'
    $account = $worker.Translate([Security.Principal.NTAccount]).Value
    $definition.Principal.UserId = $account
    $definition.Principal.LogonType = 1
    $definition.Principal.RunLevel = 0
    $definition.Settings.Enabled = $true
    $definition.Settings.AllowDemandStart = $true
    $definition.Settings.MultipleInstances = 2
    $definition.Settings.ExecutionTimeLimit = 'PT0S'
    $definition.Settings.DisallowStartIfOnBatteries = $false
    $definition.Settings.StopIfGoingOnBatteries = $false
    $definition.Settings.StartWhenAvailable = $true
    $definition.Settings.RestartInterval = 'PT1M'
    $definition.Settings.RestartCount = 3
    $trigger = $definition.Triggers.Create(8)
    $trigger.Delay = 'PT30S'
    $action = $definition.Actions.Create(0)
    $action.Path = $PythonPath
    $action.Arguments = '-E -s -B isolated.py'
    $action.WorkingDirectory = $PSScriptRoot
    $credential = [Management.Automation.PSCredential]::new($account,$secret)
    $created = $folder.RegisterTaskDefinition($name,$definition,2,$worker.Value,$credential.GetNetworkCredential().Password,1)
    $secret.Dispose()
    # Read-only discovery in the owner's context. S4U needs no stored owner password.
    $definition = $created.Definition
    $definition.RegistrationInfo.Description = '拾闻 · 只读核对本机 Tailscale 状态，不提供网络服务'
    $definition.Principal.UserId = $me.Name
    $definition.Principal.LogonType = 2
    $definition.Actions.Item(1).Arguments = '-E -s -B tailnet_state.py'
    $watch = $folder.RegisterTaskDefinition($monitorName,$definition,2,$me.Name,$null,2)
    [IO.File]::WriteAllText($active,"$OwnerSid $($worker.Value)",[Text.Encoding]::ASCII)
    $hold = Join-Path $private 'installing'
    $ready = Join-Path $state.FullName 'ready'
    [IO.File]::WriteAllText($hold,'1')
    $null = $watch.Run($null)
    Start-Sleep -Seconds 3
    if ($watch.State -ne 4) { $stage = 22; throw 'Monitor could not start' }
    $stage = 30
    Start-ScheduledTask -TaskName $name
    $stage = 18
    for ($i=0; $i -lt 28; $i++) {
        Start-Sleep -Seconds 1
        if (Test-Path -LiteralPath $ready) { break }
        $created = $folder.GetTask($name)
        if ($i -ge 5 -and $created.State -ne 4 -and $created.LastTaskResult -ne 267011) { throw 'Preflight exited' }
    }
    if (!(Test-Path -LiteralPath $ready)) {
        $stage = 1000 + 100 * $created.State + $watch.State
        throw 'Preflight timeout'
    }
    Remove-Item -LiteralPath $ready
    $stage = 12
    if ((Test-Path -LiteralPath $legacy) -ne ($null -ne $original) -or
        ($original -and [IO.File]::ReadAllText($legacy) -ne $original)) { throw 'Settings changed' }
    if (Get-NetTCPConnection -State Established -LocalPort 8765,8766 -ErrorAction SilentlyContinue) { throw 'In use' }
    if ($old -and $old.Enabled -and $old.Definition.Actions.Item(1).WorkingDirectory -eq $PSScriptRoot) {
        $old.Enabled = $false
        $restoreOld = $true
    }
    if ($manual) {
        if ($manual.HasExited) { throw 'Process changed' }
        Stop-Process -InputObject $manual
        $manualStopped = $true
        if (!$manual.WaitForExit(5000)) { throw 'Old process did not exit' }
    }
    if ($stopOld) { $old.Stop(0); $oldStopped = $true; Start-Sleep -Seconds 2 }
    $stage = 18
    Remove-Item -LiteralPath $hold
    if (!(Test-ShiwenReady)) { throw 'Service not ready' }
    exit 0
} catch {
    # Roll back only objects created or changed by this invocation.
    if ($stage -eq 30) { $stage = 300000 + ($_.Exception.GetBaseException().HResult -band 65535) }
    try {
        if ($created) {
            $created = $folder.GetTask($name)
            if ($stage -eq 18 -and $created.State -ne 4 -and $created.LastTaskResult -gt 0 -and
                $created.LastTaskResult -notin 267009,267011) {
                $stage = $created.LastTaskResult
            }
            if ($created.State -eq 4) { $created.Stop(0) }
            $folder.DeleteTask($name,0)
        }
        if ($watch) {
            if ($watch.State -eq 4) { $watch.Stop(0) }
            $folder.DeleteTask($monitorName,0)
        }
        if ($privateDir -and (Test-Path -LiteralPath $active)) { Remove-Item -LiteralPath $active }
        if ($hold -and (Test-Path -LiteralPath $hold)) { Remove-Item -LiteralPath $hold }
        if ($ready -and (Test-Path -LiteralPath $ready)) { Remove-Item -LiteralPath $ready }
        if ($newUser) {
            Disable-LocalUser -SID $worker
            if ($installRights) { Set-ShiwenLogonPolicy Rollback }
            $newConfig = Join-Path $private 'state\security.dat'
            if ($state -and (Test-Path -LiteralPath $newConfig)) { Remove-Item -LiteralPath $newConfig }
            foreach ($path in $undo.Keys) {
                $acl = Get-Acl -LiteralPath $path
                $acl.SetSecurityDescriptorSddlForm($undo[$path],'Access')
                Set-Acl -LiteralPath $path -AclObject $acl
            }
            if ($state) { [IO.Directory]::Delete($state.FullName,$false) }
            if ($privateDir) { [IO.Directory]::Delete($privateDir.FullName,$false) }
            Remove-LocalUser -SID $worker
            # Only the account created by this failed install. Never unload a profile.
            $unused = Get-CimInstance Win32_UserProfile -Filter "SID='$($worker.Value)'" -ErrorAction SilentlyContinue
            if ($unused -and !$unused.Loaded -and !$unused.Special) {
                $folderInfo = Get-Item -LiteralPath $unused.LocalPath -Force -ErrorAction SilentlyContinue
                if ($folderInfo -and $folderInfo.Parent.FullName -eq (Join-Path $env:SystemDrive 'Users') -and
                    $folderInfo.Name -match ('^' + [regex]::Escape($login) + '(\..+)?$') -and
                    !($folderInfo.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    Remove-CimInstance -InputObject $unused -ErrorAction SilentlyContinue
                }
            }
        }
    } catch { $stage = 19 }
    try {
        if ($restoreOld) { $old.Enabled = $true }
        if ($oldStopped) { $null = $old.Run($null) }
    } catch { $stage = 19 }
    if ($manualStopped -and $stage -ne 19) { exit (100000000 + $stage) }
    exit $stage
}
