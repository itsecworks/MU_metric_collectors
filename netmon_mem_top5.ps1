#####################################################################
#
# Top 5 Memory Consumers Metric Collector
#
# Collects the five process groups consuming the most physical memory.
#
# Processes with identical names are grouped together.
# Memory usage is calculated from WorkingSet64 in MB.
#
# Output format: NDJSON (one JSON object per line)
#
# Measurement interval: 30 seconds
# Cache export threshold: 5 measurements
#
# Get running job:
# Get-Job -Name "memory_top5"
#
# Stop job:
# Stop-Job -Name "memory_top5"
#
#####################################################################

# Set vendor
$Vendor = "Palo Alto"

# Set measurement interval in seconds
$timeperiod = 30

# Number of measurements to cache before exporting
[long]$CacheExportSize = 5

# Set logging paths
$binpath = "$HOME\Downloads\PSTools"
$logpath = "$binpath\log"

# Create log directory if missing
if (-not (Test-Path -Path $logpath)) {
    New-Item -ItemType Directory -Path $logpath -Force | Out-Null
}

# Shared folder where Logstash reads the data
$SharedFolderpath = Join-Path -Path $logpath -ChildPath "serverside"

if (-not (Test-Path -Path $SharedFolderpath)) {
    New-Item -ItemType Directory -Path $SharedFolderpath -Force | Out-Null
}

#####################################################################
# Collect user information
#####################################################################

$CurrentDomain = $env:USERDOMAIN
$CurrentUser = $env:USERNAME

# Timestamp for filename
$FileTimestamp = (Get-Date).ToString("yyyy-MM-dd_HH-mm-ss")

#####################################################################
# Start memory collection background job
#####################################################################

$ScriptBlock_Memory = {

    param(
        $timeperiod,
        $CacheExportSize,
        $logpath,
        $SharedFolderpath,
        $CurrentDomain,
        $CurrentUser,
        $FileTimestamp,
        $Vendor
    )

    $CmdName = "memory_top5"

    # Initialize export cache
    $ExportCache = [System.Collections.Generic.List[string]]::new()

    while ($true) {

        #################################################################
        # STEP 1. COLLECT VPN POOL IP
        #################################################################

        $gp_ipaddrs = Get-WmiObject Win32_NetworkAdapterConfiguration `
            -Filter "IPEnabled=True" |
            Where-Object {
                $_.ServiceName -eq "PanGpd"
            } |
            Select-Object -Property IPAddress

        if ([bool]$gp_ipaddrs.IPAddress) {

            [string]$GPIPv4Address = $gp_ipaddrs.IPAddress[0]

        }
        else {

            [string]$GPIPv4Address = "0.0.0.0"

        }

        #################################################################
        # STEP 2. COLLECT VPN GATEWAY IP
        #################################################################

        $GPGatewayAddress = "0.0.0.0"

        # Get PanGPS process
        $PanGPS = Get-Process -Name "PanGPS" -ErrorAction SilentlyContinue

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

        # Check routing table
        $routes = @(
            Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore |
                Where-Object {
                    $_.RouteMetric -eq 0 -and
                    $_.DestinationPrefix -match '^\d{1,3}(\.\d{1,3}){3}/32$' -and
                    $_.NextHop -ne '0.0.0.0'
                }
        )

        if ($Connections.Count -gt 0) {

            # Method 1: TCP connection
            $GPGatewayAddress = $Connections[0].RemoteAddress

        }
        elseif ($routes.Count -eq 1) {

            # Method 2: Routing table
            $GPGatewayAddress = $routes[0].DestinationPrefix.Split('/')[0]

        }
        else {

            # Method 3: PanGPS log analysis
            $GP_logPath = "C:\Program Files\Palo Alto Networks\GlobalProtect"

            $pattern = 'Gateway:\s*(?<Gateway>[\w.-]+\.gw\.gpcloudservice\.com),\s*client IP:\s*(?<ClientIP>\d{1,3}(?:\.\d{1,3}){3})'

            $results = @(
                Get-ChildItem `
                    -Path $GP_logPath `
                    -Filter "PanGPS*.log" `
                    -File `
                    -ErrorAction SilentlyContinue |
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

                $GPGatewayAddress = Resolve-DnsName `
                    -Name $latest.GPGatewayAddress `
                    -Type A `
                    -ErrorAction SilentlyContinue |
                    Where-Object {
                        $_.Type -eq "A"
                    } |
                    Select-Object -First 1 -ExpandProperty IPAddress

                if (-not $GPGatewayAddress) {

                    $GPGatewayAddress = "0.0.0.0"

                    Write-Warning "Could not resolve gateway FQDN: $($latest.GPGatewayAddress)"
                }
            }
        }

        #################################################################
        # STEP 3. COLLECT TOP 5 MEMORY CONSUMERS
        #################################################################

        $memory = [ordered]@{}

        Get-Process |
            Group-Object ProcessName |
            ForEach-Object {

                [PSCustomObject]@{

                    Name = $_.Name.ToLower()

                    Memory = [math]::Round(
                        ($_.Group |
                            Measure-Object WorkingSet64 -Sum).Sum / 1MB,
                        2
                    )
                }
            } |
            Sort-Object Memory -Descending |
            Select-Object -First 5 |
            ForEach-Object {

                $memory["$($_.Name)_mem"] = $_.Memory
            }

        #################################################################
        # STEP 4. BUILD JSON METRIC
        #################################################################

        $TimeStamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")

        $jsonBase = [ordered]@{}

        $jsonBase.Add("timestamp", $TimeStamp)
        $jsonBase.Add("vendor", $Vendor)
        $jsonBase.Add("currentdomain", $CurrentDomain)
        $jsonBase.Add("currentuser", $CurrentUser)
        $jsonBase.Add("gpgatewayaddress", $GPGatewayAddress)
        $jsonBase.Add("gpipv4address", $GPIPv4Address)
        $jsonBase.Add("subtype", $CmdName)

        # Add the top 5 process memory metrics
        foreach ($key in $memory.Keys) {

            $jsonBase.Add($key, $memory[$key])
        }

        # Convert to compressed JSON
        $json = $jsonBase | ConvertTo-Json -Compress

        #################################################################
        # STEP 5. EXPORT METRICS TO LOCAL NDJSON FILE
        #################################################################

        $LocalFile = Join-Path `
            -Path $logpath `
            -ChildPath "${CmdName}_${FileTimestamp}_${CurrentUser}.json"

        $json | Out-File `
            -FilePath $LocalFile `
            -Append `
            -Encoding UTF8

        #################################################################
        # STEP 6. ADD METRICS TO EXPORT CACHE
        #################################################################

        $ExportCache.Add($json)

        #################################################################
        # STEP 7. EXPORT CACHE TO SHARED FOLDER
        #################################################################

        if ($ExportCache.Count -ge $CacheExportSize) {

            try {

                if (Test-Path -Path $SharedFolderpath) {

                    $SharedFile = Join-Path `
                        -Path $SharedFolderpath `
                        -ChildPath "${CmdName}_${FileTimestamp}_${CurrentUser}.json"

                    $ExportCache | Out-File `
                        -FilePath $SharedFile `
                        -Append `
                        -Encoding UTF8 `
                        -ErrorAction Stop

                    # Clear cache after successful export
                    $ExportCache.Clear()
                }
                else {

                    Write-Warning "Shared folder not found: $SharedFolderpath"
                }
            }
            catch {

                Write-Warning "Export failed: $($_.Exception.Message)"
            }
        }

        #################################################################
        # STEP 8. WAIT UNTIL NEXT MEASUREMENT
        #################################################################

        Start-Sleep -Seconds $timeperiod
    }
}

#####################################################################
# START BACKGROUND JOB
#####################################################################

$JobName = "memory_top5"

$Job = Start-Job `
    -Name $JobName `
    -ScriptBlock $ScriptBlock_Memory `
    -ArgumentList @(
        $timeperiod,
        $CacheExportSize,
        $logpath,
        $SharedFolderpath,
        $CurrentDomain,
        $CurrentUser,
        $FileTimestamp,
        $Vendor
    )

#####################################################################
# MONITOR JOB
#####################################################################

while ($Job.State -eq "Running") {

    Start-Sleep -Seconds 60

    $Job = Get-Job -Id $Job.Id
}

Receive-Job -Job $Job
