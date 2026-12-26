##############################################################################################################################################################
#                                                                                                                                                            #
# This Script collects memory and cpu metric from mobile user                                                                                                #
# Syntax for output lines is json that devided by newline                                                                                                    #
# Example:                                                                                                                                                   #
# {"name":"In_Receives","currentuser":"akdaniel","gpgatewayaddress":"130.41.235.50","currentdomain":"PALOALTONETWORK","value":"1636236",                     #
# "timestamp":"2023-06-09 02:19:52","subtype":"ipstats","gpipv4address":"10.47.140.216"}                                                                     #
#                                                                                                                                                            #
##############################################################################################################################################################
#
# set the timeperiod in seconds between 2 measurements
$timeperiod = 30
# set the timeout if no reply comes
[string]$DefaultTimeout = "5000"
# set log lines to cache before trying to upload
[long]$CacheExportSize = 5

# psping binary folder
$binpath = "$home\Downloads\PSTools"
#create log folder if not exists for the logs
$logpath = "$binpath\log"
if(!(Test-Path -Path $logpath )){
    New-Item -ItemType directory -Path $logpath
}

#set the shared folder from where logstash reads the data
$SharedFolder = $logpath + "\serverside"

# Get the current username with domain to synch with globalprotect logs
$CurrentDomain = $env:userdomain
$CurrentUser = $env:username

#date with hours written in the filename
$FileTimestamp = (get-date).ToString("yyyy-MM-dd_HH-mm-ss")

$ScriptBlock = {

    param($timeperiod, $DefaultTimeout, $CacheExportSize, $binpath, $logpath, $SharedFolder, $CurrentDomain, $CurrentUser, $FileTimestamp)

    # command to execute
    $CmdName = "cpu_mem"

    $ExportCache = [System.Collections.Generic.List[string]]::new()

    while($true){

        # Get the GlobalProtect allocated IP with ServiceName PanGpd:
        $gp_ipaddrs = Get-WmiObject Win32_NetworkAdapterConfiguration -Filter IPEnabled=True | Where-Object {$_.ServiceName -eq 'PanGpd'} | Select-Object -Property IPAddress
        # Its an array of 2 IPs in Windows, the 1st one is IPv4 and the 2nd one is IPV6.
        if ([bool]$gp_ipaddrs.IPAddress) {
            [string]$GPIPv4Address = $gp_ipaddrs.IPAddress[0]
        }
        else {
            [string]$GPIPv4Address = "0.0.0.0"
        }

        # Get the processid for PanGPS
        $GPGatewayAddress = "0.0.0.0"

        # Get the Process object for PANGPS
        $PanGPS = Get-Process -Name "PanGPS" -ErrorAction SilentlyContinue

        if ($PanGPS) {

            $Connections = Get-NetTCPConnection -ErrorAction SilentlyContinue |
                Where-Object {
                    $_.OwningProcess -eq $PanGPS.Id -and
                    $_.State -eq "Established" -and
                    $_.RemoteAddress -notin @(
                        "127.0.0.1",
                        "0.0.0.0",
                        "::1",
                        "::"
                    )
                }

            if ($Connections) {
                $GPGatewayAddress = (
                    $Connections |
                    Select-Object -First 1
                ).RemoteAddress
            }
        }

        #get date for timestamp
        $TimeStamp = (get-date).ToString("yyyy-MM-dd HH:mm:ss")

        #run the command with parameters and save the output.
        $cpuTime = ((Get-Counter '\Processor(_Total)\% Processor Time').CounterSamples.CookedValue).ToString("#,0.00")
        $totalMem = (((Get-CimInstance Win32_PhysicalMemory | Measure-Object -Property capacity -Sum).Sum)/1048576).ToString()
        $availMem = ((Get-Counter '\Memory\Available MBytes').CounterSamples.CookedValue).ToString()
        $usageMem = (100 * ($totalMem - $availMem) / $totalMem).ToString("#,0.00")

        $jsonBase = @{}
        $jsonBase.Add("timestamp",$TimeStamp)
        $jsonBase.Add("currentdomain",$CurrentDomain)
        $jsonBase.Add("currentuser",$CurrentUser)
        $jsonBase.Add("gpgatewayaddress",$GPGatewayAddress)
        $jsonBase.Add("gpipv4address",$GPIPv4Address)
        $jsonBase.Add("subtype",$CmdName)
        $jsonBase.Add("usagecpu",[long]$cpuTime)
        $jsonBase.Add("totalmem",[long]$totalMem)
        $jsonBase.Add("availmem",[long]$availMem)
        $jsonBase.Add("usagemem",[long]$usageMem)
        $jsonBase | ConvertTo-Json -Compress | Out-File -FilePath "$logpath\${CmdName}_${FileTimestamp}_${CurrentUser}.json" -Append -Encoding Utf8

        # Add NDJSON formatted measurement to cache
        $ExportCache.Add(
            ($jsonBase | ConvertTo-Json -Compress)
        )

        # Export when cache reaches threshold
        if ($ExportCache.Count -ge $CacheExportSize) {

            try {
                if (Test-Path -Path $SharedFolder) {

                    $ExportCache | Out-File `
                        -FilePath "$SharedFolder\${CmdName}_${FileTimestamp}_${CurrentUser}.json" `
                        -Append `
                        -Encoding utf8 `
                        -ErrorAction Stop

                    # Clear cache only after successful export
                    $ExportCache.Clear()
                }
            }
            catch {
                Write-Warning "Export failed: $($_.Exception.Message)"
            }
        }

        Start-Sleep -Seconds $timeperiod

    }

}

$CmdName = "cpu_mem"

$Job = Start-Job `
    -Name $CmdName `
    -ScriptBlock $ScriptBlock `
    -ArgumentList @(
        $timeperiod,
        $DefaultTimeout,
        $CacheExportSize,
        $binpath,
        $logpath,
        $SharedFolder,
        $CurrentDomain,
        $CurrentUser,
        $FileTimestamp
    )

while ($Job.State -eq "Running") {
    Start-Sleep -Seconds 60
    $Job = Get-Job -Id $Job.Id
}

Receive-Job -Job $Job