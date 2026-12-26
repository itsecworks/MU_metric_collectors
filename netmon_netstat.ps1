##############################################################################################################################################################
#                                                                                                                                                            #
# This Script collects measurements from netstat command                                                                                                     #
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
    $CmdName = "netstats"
    $Cmd = "netstat"
    $CmdParams = "-e" -split " "

    $counter = 0
    [array]$ExportCache = $null

    while($true){

        # Get the GlobalProtect allocated IP with ServiceName PanGpd:
        $gp_ipaddrs = Get-WmiObject Win32_NetworkAdapterConfiguration -Filter IPEnabled=True | where {$_.ServiceName -eq 'PanGpd'} | Select-Object -Property IPAddress
        # Its an array of 2 IPs in Windows, the 1st one is IPv4 and the 2nd one is IPV6.
        if ([bool]$gp_ipaddrs.IPAddress) {
            [string]$GPIPv4Address = $gp_ipaddrs.IPAddress[0]
        }
        else {
            [string]$GPIPv4Address = "0.0.0.0"
        }

        # Get the processid for PanGPS
        $pangps_pid = (Get-Process | Where-Object {$_.ProcessName -match 'PanGPS'}).Id

        # Get the GlobalProtect Gateway IP from netstat with the processid:
        $pangps_conns = (netstat -ano | Select-String -Pattern $pangps_pid)
        Foreach ($item in $pangps_conns) {
            $item = $item -replace '^\s+', ''
            $item = $item -split '\s+'
            $Proto = $item[0]
            $LocalAddressPort = $item[1]
            $ForeignAddressPort = $item[2]
            if ($ForeignAddressPort -notlike "127.0.0.*" -and $ForeignAddressPort -notlike "0.0.0.*" -and $ForeignAddressPort -notlike '`*:`*') {
                $GPGatewayAddress = ($ForeignAddressPort -split ':')[0]
            }
        }

        if (![bool]$GPGatewayAddress) {
            $GPGatewayAddress = "0.0.0.0"
        }

        #get date for timestamp
        $TimeStamp = (get-date).ToString("yyyy-MM-dd HH:mm:ss")

        #run the command with parameters and save the output.
        $Output = & "$Cmd" $CmdParams

       $p1 = "(?<measurement_name>.*)\s+(?<measurement_value_recv>\d+)\s+(?<measurement_value_sent>\d+)"

        Foreach ($item in $Output) {
            $result = [regex]::Matches($item, $p1)
            if ([bool]$result[0]) {
                $name = ($result[0].Groups['measurement_name'].Value).Trim().replace(" ","_")
                $value_recv = ($result[0].Groups['measurement_value_recv'].Value).Trim().replace(" ","_")
                $value_sent = ($result[0].Groups['measurement_value_sent'].Value).Trim().replace(" ","_")
                $name_recv = $name + "_recv"
                $name_sent = $name + "_sent"
                $jsonBase = @{}
                $jsonBase.Add("timestamp",$TimeStamp)
                $jsonBase.Add("currentdomain",$CurrentDomain)
                $jsonBase.Add("currentuser",$CurrentUser)
                $jsonBase.Add("gpgatewayaddress",$GPGatewayAddress)
                $jsonBase.Add("gpipv4address",$GPIPv4Address)
                $jsonBase.Add("subtype",$CmdName)
                $jsonBase.Add($name_recv,[long]$value_recv)
                $jsonBase.Add($name_sent,[long]$value_sent)
                $jsonBase | ConvertTo-Json -Compress | Out-File -FilePath "$logpath\${CmdName}_${FileTimestamp}_${CurrentUser}.json" -Append -Encoding Utf8
                $ExportCache += $jsonBase | ConvertTo-Json -Compress
            }
        }

        $counter++
        if ($counter%$CacheExportSize -eq 0 -and (Test-Path -Path $SharedFolder )){
            $ExportCache | Out-File -FilePath "$SharedFolder\${CmdName}_${FileTimestamp}_${CurrentUser}.json" -Append -Encoding utf8
            if ($?){ [array]$ExportCache = $null }
        }

        sleep $timeperiod

    }

}

Start-Job -Name $CmdName -scriptblock $ScriptBlock -ArgumentList($timeperiod, $DefaultTimeout, $CacheExportSize, $binpath, $logpath, $SharedFolder, $CurrentDomain, $CurrentUser, $FileTimestamp)

while ((Get-Job).State -contains 'Running') {
    Start-Sleep 60
}