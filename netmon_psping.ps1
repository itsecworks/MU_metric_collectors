##############################################################################################################################################################
#                                                                                                                                                            #
# This Script collects measurements from netstat command                                                                                                     #
# Syntax for output lines is json that devided by newline                                                                                                    #
# Example:                                                                                                                                                   #
# {"name":"In_Receives","currentuser":"akdaniel","gpgatewayaddress":"130.41.235.50","currentdomain":"PALOALTONETWORK","value":"1636236",                     #
# "timestamp":"2023-06-09 02:19:52","subtype":"ipstats","gpipv4address":"10.47.140.216"}                                                                     #
#                                                                                                                                                            #
#  To get running job use
#  Get-Job -State Running
#  To kill it use
#  Stop-Job -Id ...
##############################################################################################################################################################

# set vendor
$Vendor = "Palo Alto"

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

################################################################
# Install psping if missing                                    #
################################################################

$Cmd = Join-Path -Path $binpath -ChildPath "psping.exe"

if (-not (Test-Path -Path $Cmd -PathType Leaf)) {
    Write-Output "psping.exe not found. Downloading from Microsoft Sysinternals..."

    # Ensure the destination folder exists
    if (-not (Test-Path -Path $binpath)) {
        New-Item -Path $binpath -ItemType Directory -Force | Out-Null
    }

    $zipUrl = "https://download.sysinternals.com/files/PSTools.zip"
    $tempZip = Join-Path -Path $env:TEMP -ChildPath "PSTools.zip"
    $tempExtract = Join-Path -Path $env:TEMP -ChildPath "PSTools_Extract"

    try {
        # Download and extract the archive
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -Uri $zipUrl -OutFile $tempZip -UseBasicParsing
        Expand-Archive -Path $tempZip -DestinationPath $tempExtract -Force

        # Move psping.exe to your target folder (use psping64.exe if you prefer 64-bit)
        Copy-Item -Path (Join-Path $tempExtract "psping.exe") -Destination $Cmd -Force

        # Dummy run to silently accept the EULA and suppress help output
        & $Cmd -accepteula | Out-Null

        Write-Output "Successfully installed and initialized psping.exe at $Cmd"
    }
    catch {
        Write-Error "Failed to download or extract PsPing: $_"
        exit 1
    }
    finally {
        # Clean up temporary files
        Remove-Item -Path $tempZip, $tempExtract -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# Verify availability and run
if (Test-Path -Path $Cmd -PathType Leaf) {
    Write-Output "psping.exe is ready at $Cmd"
    # Example usage (no -accepteula needed now): & $Cmd google.com:443
}

# Get the current username with domain to synch with globalprotect logs
$CurrentDomain = $env:userdomain
$CurrentUser = $env:username

#date with hours written in the filename
$FileTimestamp = (get-date).ToString("yyyy-MM-dd_HH-mm-ss")

# define the host to ping with icmp or to tcp syn if port is set with colon after the IP.
[array]$PingTable = $null
# 1. icmp Ping test to GP Gateway (dynamic object or dummy object)
# This tests the connection out the Prisma Gateway Firewalls to the Internet to the VPN gateway. Dont change it!
$PingTable += [PSCustomObject]@{ Name = "gp_gateway"; PingTarget = "66.66.66.66" }
# 2. icmp Ping test to local Gateway (dynamic object or dummy object)
# This tests the connection to the local gateway. Dont change it!
$PingTable += [PSCustomObject]@{ Name = "df_gateway"; PingTarget = "66.66.66.66" }
# 3. icmp Ping test to Google root DNS
# This tests the connection out the Prisma Gateway Firewalls to the Internet
$PingTable += [PSCustomObject]@{ Name = "google_root_dns"; PingTarget = "8.8.8.8" }
# 4. tcp Ping test to cnn.com tcp 443
# This tests the connection out the Prisma Gateway Firewalls to the Internet
$PingTable += [PSCustomObject]@{ Name = "cnn_http"; PingTarget = "151.101.195.5:443" }
# 5. tcp Ping test to internal server
# This tests the connection through the Prisma Gateway -> Prisma Sevice Connection
$PingTable += [PSCustomObject]@{ Name = "jira_server_http"; PingTarget = "104.26.3.85:443" }
# 6. tcp Ping test to Internal server 2
# This tests the connection through the Prisma Gateway -> Prisma Sevice Connection
$PingTable += [PSCustomObject]@{ Name = "confluence_server_http"; PingTarget = "10.0.16.130:443" }
# 7. icmp Ping test to intranet
# This tests the connection through the Prisma Gateway -> Prisma Sevice Connection
$PingTable += [PSCustomObject]@{ Name = "intranet"; PingTarget = "104.21.29.97" }


Foreach($Ping in $PingTable){

    $ScriptBlock_Ping = {

        param($timeperiod, $DefaultTimeout, $CacheExportSize, $binpath, $logpath, $SharedFolder, $CurrentDomain, $CurrentUser, $FileTimestamp, $Ping, $vendor, $Cmd)

        # PsPing produces UTF-16LE output
        # Configure PowerShell to decode it correctly
        [Console]::OutputEncoding = [System.Text.Encoding]::Unicode

        $CmdName = "psping"
        $CmdParams = "-n 1 -w 0 $($Ping.PingTarget) -nobanner" -split " "

        $ExportCache = [System.Collections.Generic.List[string]]::new()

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
            # STEP 3. COLLECT PING METRICS                                    #
            ###################################################################

            # fillup the gp_gateway dummy object with real IP of the VPN gateway
            if ($Ping.Name -eq "gp_gateway") {
                $Ping.PingTarget = $GPGatewayAddress
                $CmdParams = "-n 1 -w 0 $($Ping.PingTarget) -nobanner" -split " "
            }
            # fillup the df_gateway dummy object with real IP of the default gateway
            elseif ($Ping.Name -eq "df_gateway") {
                $Ping.PingTarget = (Get-NetRoute "0.0.0.0/0").NextHop
                $CmdParams = "-n 1 -w 0 $($Ping.PingTarget) -nobanner" -split " "
            }

            #run the psping command with parameters and save the output.
            # Run PsPing and remove embedded NULL characters if encoding not changed
            #$Output = (& $Cmd @CmdParams) -replace "`0", ""
            $Output = & "$Cmd" $CmdParams

            # check if PingTarget contains port number and use tcp ping instead of icmp.
            if ($CmdParams[4].Contains(':')) {

                #named capture group
                # pattern with ms value for tcp
                $p1 = "Connecting to (?<DestinationIP>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(?<DestinationPort>\d+): from (?<SourceIP>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(?<SourcePort>\d+): (?<ReplyTime>\d+\.\d+)ms"
                # pattern without ms value for tcp
                $p2 = "Connecting to (?<DestinationIP>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(?<DestinationPort>\d+): from (?<SourceIP>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(?<SourcePort>\d+):"

                $result = [regex]::Matches($Output, $p1)

                if ([bool]$result[0]) {
                    $rtt = $result[0].Groups['ReplyTime'].Value
                }
                else {
                    $result = [regex]::Matches($Output, $p2)
                    $rtt = $DefaultTimeout
                }

                $DstIP = $result[0].Groups['DestinationIP'].Value
                $DstPort = $result[0].Groups['DestinationPort'].Value
                $SrcIP = $result[0].Groups['SourceIP'].Value

            }
            # If PingTarget does not contain port number use icmp.
            else {

                if ($Output[4].Contains('100% loss')) {
                    # pattern without ms value for icmp if all packets lost
                    $p1 = "Ping statistics for (?<DestinationIP>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):"
                    $result = [regex]::Matches($Output, $p1)
                    $DstIP = $result[0].Groups['DestinationIP'].Value
                    $rtt = $DefaultTimeout
                }
                else {
                    # pattern with ms value for icmp
                    #$p1 = "Reply from (?<DestinationIP>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}): (?<ReplyTime>\d+\.\d+)ms"
                    $p1 = 'Reply\s+from\s+(?<DestinationIP>\d{1,3}(?:\.\d{1,3}){3}):\s*(?<ReplyTime>\d+(?:\.\d+)?)\s*ms'
                    $result = [regex]::Matches($Output, $p1)
                    $DstIP = $result[0].Groups['DestinationIP'].Value
                    $rtt = $result[0].Groups['ReplyTime'].Value
                }
            }

            ###################################################################
            # STEP 4. EXPORT METRICS TO FILE IN JSON FORMATTED LINE (NDJSON)  #
            ###################################################################

            #get date for timestamp
            $TimeStamp = (get-date).ToString("yyyy-MM-dd HH:mm:ss")

            $jsonBase = @{}
            $jsonBase.Add("timestamp",$TimeStamp)
            $jsonBase.Add("vendor",$vendor)
            $jsonBase.Add("currentdomain",$CurrentDomain)
            $jsonBase.Add("currentuser",$CurrentUser)
            $jsonBase.Add("gpgatewayaddress",$GPGatewayAddress)
            $jsonBase.Add("gpipv4address",$GPIPv4Address)
            $jsonBase.Add("subtype",$CmdName)
            $jsonBase.Add("dstip",$DstIP)
            $jsonBase.Add("dstname",$Ping.Name)
            $jsonBase.Add("rtt",[long]$rtt)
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

            Start-Sleep -Seconds $timeperiod

        }

    }

    $CmdName = "psping"
    $JobName = $CmdName + "_" +  $Ping.Name

    $Job = Start-Job `
        -Name $JobName `
        -ScriptBlock $ScriptBlock_Ping `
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
            $Ping,
            $Vendor,
            $Cmd
        )

}

while ($Job.State -eq "Running") {
    Start-Sleep -Seconds 60
    $Job = Get-Job -Id $Job.Id
}

Receive-Job -Job $Job