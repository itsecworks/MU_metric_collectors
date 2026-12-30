##############################################################################################################################################################
#                                                                                                                                                            #
# This Script collects measurements from netstat command                                                                                                     #
# Syntax for output lines is json that devided by newline                                                                                                    #
# Example:                                                                                                                                                   #
# {"name":"Retransmitted_Segments","currentuser":"akdaniel","gpgatewayaddress":"130.41.235.50","currentdomain":"PALOALTONETWORK","value":"1373",             #
#   "timestamp":"2023-06-09 02:19:46","subtype":"tcpstats","gpipv4address":"10.47.140.216"}                                                                  #
#                                                                                                                                                            #
#  To get running job use
#  Get-Job -State Running
#  To kill it use
#  Stop-Job -Id ...
##############################################################################################################################################################

# set vendor
$vendor = "Palo Alto"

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
$SharedFolderpath = $logpath + "\serverside"
if(!(Test-Path -Path $SharedFolderpath )){
    New-Item -ItemType directory -Path $SharedFolderpath
}

# Get the current username with domain to synch with globalprotect logs
$CurrentDomain = $env:userdomain
$CurrentUser = $env:username

#date with hours written in the filename
$FileTimestamp = (get-date).ToString("yyyy-MM-dd_HH-mm-ss")

$ScriptBlock = {

    param($timeperiod, $DefaultTimeout, $CacheExportSize, $binpath, $logpath, $SharedFolder, $CurrentDomain, $CurrentUser, $FileTimestamp, $vendor)

    # command to execute
    $CmdName = "tcp_stats"
    $Cmd = "netsh interface ipv4 show tcpstats"

    $ExportCache = [System.Collections.Generic.List[string]]::new()

    function Is-Numeric ($Value) {
      return $Value -match "^(\d+|\.\d+|\d+\.\d+)$"
    }

    while($true){

        ###################################################################
        # STEP 1. COLLECT VPN POOL IP                                     #
        ###################################################################
        # Get the GlobalProtect allocated IP with ServiceName PanGpd:
        $gp_ipaddrs = Get-WmiObject Win32_NetworkAdapterConfiguration -Filter IPEnabled=True | Where-Object {$_.ServiceName -eq 'PanGpd'} | Select-Object -Property IPAddress
        # Its an array of 2 IPs in Windows, the 1st one is IPv4 and the 2nd one is IPV6.
        if ([bool]$gp_ipaddrs.IPAddress) {
            [string]$GPIPv4Address = $gp_ipaddrs.IPAddress[0]
        }
        else {
            [string]$GPIPv4Address = "0.0.0.0"
        }

        ###################################################################
        # STEP 2. COLLECT VPN GATEWAY IP                                  #
        ###################################################################

        # Set the initial value for GP gateway address
        # Order of finding the gp gateway address:
        # 1. Check TCP connection for an established PanGPS connection if client uses SSL
        # 2. Check routing table if no TCP connection is found, check for unique /32 route with RouteMetric equal to 0
        # 3. Check the GP client log files if neither of the above methods succeeds and extract the latest gateway with named capture groups from PanGPS*.logs

        # Initial value
        $GPGatewayAddress = "0.0.0.0"

        # Get the PanGPS process
        $PanGPS = Get-Process -Name "PanGPS" -ErrorAction SilentlyContinue

        # 1. Check TCP connections
        $Connections = @()

        if ($PanGPS) {
            $Connections = @(
                Get-NetTCPConnection -ErrorAction SilentlyContinue |
                    Where-Object {
                        $_.OwningProcess -in @($PanGPS.Id) -and
                        $_.State -eq "Established" -and
                        $_.RemoteAddress -notin @(
                            "127.0.0.1",
                            "0.0.0.0",
                            "::1",
                            "::"
                        )
                    }
            )
        }

        # 2. Check routing table
        $routes = @(
            Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore |
                Where-Object {
                    $_.RouteMetric -eq 0 -and
                    $_.DestinationPrefix -match '^\d{1,3}(\.\d{1,3}){3}/32$' -and
                    $_.NextHop -ne '0.0.0.0'
                }
        )

        # 3. Determine gateway using IF / ELSEIF / ELSE

        if ($Connections.Count -gt 0) {

            # Method 1: TCP connection
            $GPGatewayAddress = $Connections[0].RemoteAddress

        } elseif ($routes.Count -eq 1) {

            # Method 2: RouteMetric 0
            $GPGatewayAddress = $routes[0].DestinationPrefix.Split('/')[0]

        } else {

            # Method 3: PanGPS log analysis
            $GP_logPath = "C:\Program Files\Palo Alto Networks\GlobalProtect"

            $pattern = 'Gateway:\s*(?<Gateway>[\w.-]+\.gw\.gpcloudservice\.com),\s*client IP:\s*(?<ClientIP>\d{1,3}(?:\.\d{1,3}){3})'

            $results = @(
                Get-ChildItem -Path $GP_logPath -Filter "PanGPS*.log" -File -ErrorAction SilentlyContinue |
                    Select-String -Pattern $pattern |
                    ForEach-Object {

                        $match = [regex]::Match($_.Line, $pattern)

                        $timestampMatch = [regex]::Match(
                            $_.Line,
                            '\d{1,2}/\d{1,2}/\d{2}\s+\d{2}:\d{2}:\d{2}:\d{3}'
                        )

                        if ($match.Success -and $timestampMatch.Success) {

                            [PSCustomObject]@{
                                Timestamp = [datetime]::ParseExact(
                                    $timestampMatch.Value,
                                    "MM/dd/yy HH:mm:ss:fff",
                                    [System.Globalization.CultureInfo]::InvariantCulture
                                )
                                GPGatewayAddress = $match.Groups["Gateway"].Value
                                ClientIP = $match.Groups["ClientIP"].Value
                            }
                        }
                    }
            )
            if ($results.Count -gt 0) {

                $latest = $results |
                    Sort-Object Timestamp -Descending |
                    Select-Object -First 1

                # Resolve gateway FQDN to IPv4
                $GPGatewayAddress = Resolve-DnsName `
                    -Name $latest.GPGatewayAddress `
                    -Type A `
                    -ErrorAction SilentlyContinue |
                    Where-Object { $_.Type -eq "A" } |
                    Select-Object -First 1 -ExpandProperty IPAddress

                if (-not $GPGatewayAddress) {
                    $GPGatewayAddress = "0.0.0.0"
                    Write-Warning "Could not resolve gateway FQDN: $($latest.GPGatewayAddress)"
                }

            } else {
                Write-Warning "No matching gateway address found."
            }
        }

        ###################################################################
        # STEP 3. COLLECT CPU AND MEMORY USAGE                            #
        ###################################################################

        #run the command with parameters and save the output.
        $Output = Invoke-Expression $Cmd

        ###################################################################
        # STEP 4. EXPORT METRICS TO FILE IN JSON FORMATTED LINE (NDJSON)  #
        ###################################################################

        #get date for timestamp
        $TimeStamp = (get-date).ToString("yyyy-MM-dd HH:mm:ss")

        $p1 = "(?<measurement_name>.*):\s+(?<measurement_value>.*)"
        Foreach ($item in $Output) {
            $result = [regex]::Matches($item, $p1)
            if ([bool]$result[0]) {
                $name = ($result[0].Groups['measurement_name'].Value).replace(" ","_")
                $value = ($result[0].Groups['measurement_value'].Value).replace(" ","_")
                if (Is-Numeric $value) {
                    $value = [long]$value
                    $jsonBase = @{}
                    $jsonBase.Add("timestamp",$TimeStamp)
                    $jsonBase.Add("vendor",$vendor)
                    $jsonBase.Add("currentdomain",$CurrentDomain)
                    $jsonBase.Add("currentuser",$CurrentUser)
                    $jsonBase.Add("gpgatewayaddress",$GPGatewayAddress)
                    $jsonBase.Add("gpipv4address",$GPIPv4Address)
                    $jsonBase.Add("subtype",$CmdName)
                    $jsonBase.Add($name,$value)
                    $jsonBase | ConvertTo-Json -Compress | Out-File -FilePath "$logpath\${CmdName}_${FileTimestamp}_${CurrentUser}.json" -Append -Encoding Utf8
                    #########################################################################
                    # STEP 5. EXPORT METRICS TO CACHE FILE IN JSON FORMATTED LINE (NDJSON)  #
                    #########################################################################
                    #
                    # When logstash harvests the metrics it removes all files imported
                    # Only those files remain in the shared folder that logstash not yet imported
                    #
                    # Add NDJSON formatted measurement to cache
                    $ExportCache.Add(
                        ($jsonBase | ConvertTo-Json -Compress)
                    )

                    # Export when cache reaches threshold
                    if ($ExportCache.Count -ge $CacheExportSize) {

                        try {
                            if (Test-Path -Path $SharedFolderpath) {

                                $ExportCache | Out-File `
                                    -FilePath "$SharedFolderpath\${CmdName}_${FileTimestamp}_${CurrentUser}.json" `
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
                }
            }
        }

        Start-Sleep -Seconds $timeperiod
    }

}

$CmdName = "tcp_stats"

$Job = Start-Job `
    -Name $CmdName `
    -ScriptBlock $ScriptBlock `
    -ArgumentList @(
        $timeperiod,
        $DefaultTimeout,
        $CacheExportSize,
        $binpath,
        $logpath,
        $SharedFolderpath,
        $CurrentDomain,
        $CurrentUser,
        $FileTimestamp,
        $vendor
    )

while ($Job.State -eq "Running") {
    Start-Sleep -Seconds 60
    $Job = Get-Job -Id $Job.Id
}

Receive-Job -Job $Job