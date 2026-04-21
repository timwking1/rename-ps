#==============================================================================
#   rename.ps1
#   tking251
#   10-Oct 2025
#   Ivy Tech Community College OIT
#==============================================================================

#==============================================================================
#   This script can be used to remotely mass-rename PCs with minimal disruption 
#   to users. A list of PCs is loaded from a local .CSV file named "rename.csv"
#   which contains two columns labelled "OldName" and "NewName."
#   Renames will take effect the next time the user reboots their machine.
#==============================================================================

#==============================================================================
# Optional Parameters:
# ***Name of the .csv file containing PC names ***
[string]$csvPath = "$PSScriptRoot\rename.csv"

# Manual array of computers to rename
# ***If a .csv file is not found these will be used instead***
$computers = @(
    [PSCustomObject]@{ OldName = "ABCD-1234-001"; NewName = "ABCD-1234-X01" }
)
#
#
#==============================================================================

[string]$username = [Environment]::UserName

$path = (Get-Command powershell.exe).Path
[string]$hostname = (Get-CimInstance Win32_ComputerSystem).Name
[bool]$force = $true
[int]$rL = 5

#==============================================================================
#   Message string table
#==============================================================================
$msg = @{
    ELEVATION_RESTART   = "Restarting PowerShell with elevation on {0}..."
    WELCOME_MSG         = "`nTim's Magic PC Rename Script!"
    CREDENTIAL_MSG      = "`nEnter password for {0}"
    CREDENTIAL_INVALID  = "`nInvalid credentials for {0}, please try again or leave empty to cancel"
    CREDENTIAL_ERR      = "`nError validating credentials: {0}"
    PW_ATTEMPTS         = "`nMaximum password attempts reached"
    RENAME_MSG          = "`nRenaming {0} -> {1}..."
    RENAME_SUCCESS      = "`nSUCCESS: {0} renamed to {1}"
    RENAME_FAIL         = "`nFAILED: Could not rename {0} "
    CSV_NOT_FOUND       = "`nCSV file not found at {0}"
    CSV_FALLBACK        = "`nUsing PC names embedded in script instead..."
    CSV_INVALID         = "`nInvalid CSV format at {0}"
    CSV_EMPTY           = "`nCSV file at {0} is empty (no computer names)"
    CSV_FORMAT_A        = "`nRow 0, Column 0 should contain 'OldName'"
    CSV_FORMAT_B        = "`nRow 0, Column 1 should contain 'NewName'"
    DUPLICATE_NAME      = "`nDuplicate NewNames detected"
    INVALID_NAME        = "`nSkipping invalid entry: OldName='{0}', NewName='{1}'"
    RESTRICTED_NAME     = "`n{0} is a reserved name and cannot be used. Skipping entry..."
    NO_VALID_ENTRIES    = "`nNo valid computer entries provided"
    WARNING_HEADER      = "`nWARNING: The following computers will be renamed: "
    WARNING_ITEM        = "`t{0} -> {1}"
    WARNING_PROMPT      = "`nProceed with renaming? (Y/N)"
    WARNING_CANCEL      = "`nOperation cancelled by user"
    EXIT_MSG            = "`nPress Enter to exit"
}

#==============================================================================
#   Reserved (disallowed) names for Windows/AD/DNS
#==============================================================================
[string[]]$reserved = @(
    "ANONYMOUS", "AUTHENTICATED USER", "AUX"
    "BATCH", "BUILTIN",
    "CREATOR GROUP", "CREATOR GROUP SERVER", "CREATOR OWNER", "CREATOR OWNER SERVER", "CON",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "DIALUP", "DIGEST AUTH", "DOMAIN",
    "ENTERPRISE",
    "GATEWAY", "GW",
    "INTERACTIVE", "INTERNET",
    "LOCAL", "LOCAL SYSTEM",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    "NETWORK", "NETWORK SERVICE", "NT AUTHORITY", "NT DOMAIN", "NTLM AUTH", "NULL",
    "PROXY", "PRN",
    "REMOTE INTERACTIVE", "RESTRICTED",
    "SCHANNEL AUTH", "SELF", "SERVER", "SERVICE", "SYSTEM",
    "TERMINAL SERVER", "THIS ORGANIZATION", "TAC",
    "USERS",
    "WORLD"
)

#==============================================================================
#   Function to display exit message
#==============================================================================
function Exit_f
{
    Read-Host -Prompt $msg.EXIT_MSG
    exit
}

#==============================================================================
#   Elevated console check
#==============================================================================
if(-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) 
{
    Write-Host ($msg.ELEVATION_RESTART -f $hostname)
    Start-Process -FilePath $path -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$($MyInvocation.MyCommand.Path)`"" -Verb RunAs
    exit
}

#==============================================================================
#   Display welcome message
#==============================================================================
Write-Host ($msg.WELCOME_MSG) -ForegroundColor Green

#==============================================================================
#   Prompt for domain credential
#==============================================================================
$cred = $null
$attempts = 0
$ptr = [IntPtr]::Zero
$context = $null

#   Import .NET namespace for AD DS account management
Add-Type -AssemblyName System.DirectoryServices.AccountManagement

try
{
    #   Open a new domain context
    $context = New-Object System.DirectoryServices.AccountManagement.PrincipalContext([System.DirectoryServices.AccountManagement.ContextType]::Domain)

    while(-not $cred)
    {
        if($attempts -ge $rL)
        {
            Write-Host ($msg.PW_ATTEMPTS) -ForegroundColor Red
            Exit_f
        }

        $attempts++
        $securePassword = Read-Host -Prompt ($msg.CREDENTIAL_MSG -f $username) -AsSecureString

        #   Exit if field left blank
        if(-not $securePassword -or $securePassword.Length -eq 0)
        {
            Exit_f
        }

        $cred = New-Object System.Management.Automation.PSCredential($username, $securePassword)
        try
        {
            #   Briefly convert the securePassword to a BSTR
            $ptr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
            if(-not $context.ValidateCredentials($username, [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)))
            {
                Write-Host ($msg.CREDENTIAL_INVALID -f $username) -ForegroundColor Red
                $cred = $null
            }
        }
        catch
        {
            #   Handles other errors (network, server, etc.)
            Write-Host ($msg.CREDENTIAL_ERR -f $_.Exception.Message) -ForegroundColor Red
            $cred = $null
        }
        finally
        {
            if($ptr -ne [IntPtr]::Zero)
            {
                #   Zero out the BSTR and free() it's pointer
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
                $ptr = [IntPtr]::Zero
            }
            #   Dispose on failed attempts
            if(-not $cred -and $securePassword)
            {
                $securePassword.Dispose()
            }
        }
    }
}

#   Dispose of the domain context
finally 
{
    if($context)
    {
        $context.Dispose()
    }
}

#==============================================================================
#   Initialize and load CSV data
#==============================================================================
$csvData = $null
if(Test-Path $csvPath)
{
    try
    {
        $csvData = Import-Csv -Path $csvPath
        #   Validate CSV input
        #   Handle edge case where data is empty
        if($csvData.Count -eq 0)
        {
            Write-Host ($msg.CSV_EMPTY -f $csvPath) -ForegroundColor Yellow
            
            Exit_f
        }
        #   Validate format
        if(($csvData | Get-Member -Name "OldName" -MemberType NoteProperty) -and ($csvData | Get-Member -Name "NewName" -MemberType NoteProperty))
        {
            $computers = $csvData
        }
        else
        {
            Write-Host ($msg.CSV_INVALID -f $csvPath) -ForegroundColor Yellow
            Write-Host ($msg.CSV_FORMAT_A -f $csvPath) -ForegroundColor Yellow
            Write-Host ($msg.CSV_FORMAT_B -f $csvPath) -ForegroundColor Yellow

            Exit_f
        }
    }
    #   Catch if .csv file is corrupt/wrong format
    catch
    {
        Write-Host ($msg.CSV_INVALID -f $csvPath) -ForegroundColor Yellow
        Write-Host ("$($_.Exception.Message)") -ForegroundColor DarkRed

        Exit_f
    }
}
else
{
    Write-Host ($msg.CSV_NOT_FOUND -f $csvPath) -ForegroundColor Yellow
    Write-Host ($msg.CSV_FALLBACK -f $csvPath) -ForegroundColor Yellow
}
#==============================================================================
#   Validate computer names
#==============================================================================

#   Check for duplicate NewNames
$duplicates = $computers.NewName | Group-Object | Where-Object {$_.Count -gt 1}
if($duplicates)
{
    Write-Host ($msg.DUPLICATE_NAME) -ForegroundColor Red
    Exit_f
}   

#   Create a new array that only holds valid computer names
$valid = @()

foreach($computer in $computers)
{
    #   Empty Columns/Rows
    if([string]::IsNullOrWhiteSpace($computer.OldName) -or
    [string]::IsNullOrWhiteSpace($computer.NewName))
    {
        Write-Host ($msg.INVALID_NAME -f $computer.OldName, $computer.NewName) -ForegroundColor Yellow
        continue
    }
    #   Identical Old and New names
    if($computer.OldName -eq $computer.NewName)
    {
        Write-Host ($msg.INVALID_NAME -f $computer.OldName, $computer.NewName) -ForegroundColor Yellow
        continue
    }

    #   Check if NewName meets AD/NetBIOS/DNS name criteria:
    if($computer.NewName.Length -gt 15)
    {
        Write-Host ($msg.INVALID_NAME -f $computer.OldName, $computer.NewName) -ForegroundColor Yellow
        continue
    }
    if(-not ($computer.NewName -match '^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$'))
    {
        Write-Host ($msg.INVALID_NAME -f $computer.OldName, $computer.NewName) -ForegroundColor Yellow
        continue
    }
    if($computer.NewName -match '^\d+$')
    {
        Write-Host ($msg.INVALID_NAME -f $computer.OldName, $computer.NewName) -ForegroundColor Yellow
        continue
    }
    if($computer.NewName[0] -eq "-")
    {
        Write-Host ($msg.INVALID_NAME -f $computer.OldName, $computer.NewName) -ForegroundColor Yellow
        continue
    }
    #   Check restricted/reserved names
    if($reserved -contains $computer.NewName.ToUpper())
    {
        Write-Host ($msg.RESTRICTED_NAME -f $computer.NewName) -ForegroundColor Yellow
        continue
    }

    $valid += $computer
}

$computers = $valid

#   handle an edge case where all rows are invalid
if($computers.Count -eq 0)
{
    Write-Host $msg.NO_VALID_ENTRIES -ForegroundColor Red
    Exit_f
}

#==============================================================================
#   Confirmation prompt
#==============================================================================
Write-Host $msg.WARNING_HEADER -ForegroundColor Red

foreach($computer in $computers)
{
    Write-Host ($msg.WARNING_ITEM -f $computer.OldName, $computer.NewName)
}

$confirmation = Read-Host -Prompt $msg.WARNING_PROMPT

if($confirmation -notmatch '^[Yy]$')
{
    Write-Host $msg.WARNING_CANCEL -ForegroundColor Red
    Exit_f
}

#==============================================================================
#   Rename Computers
#==============================================================================
foreach($computer in $computers)
{
    Write-Host ($msg.RENAME_MSG -f $($computer.OldName), $($computer.NewName)) -ForegroundColor Yellow
    $params = @{
        ComputerName     = $computer.OldName
        NewName          = $computer.NewName
        DomainCredential = $cred
        ErrorAction      = 'Stop'
    }
    if($force) 
    { 
        $params.Add("Force", $true) 
    }
    try 
    {
        Rename-Computer @params
        Write-Host ($msg.RENAME_SUCCESS -f $($computer.OldName), $($computer.NewName)) -ForegroundColor Green
    }
    catch 
    {
        Write-Host ($msg.RENAME_FAIL -f $($computer.OldName)) -ForegroundColor Red
        Write-Host "Error: $($_.Exception.Message)" -ForegroundColor DarkRed
    }
}

Exit_f
