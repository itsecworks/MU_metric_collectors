#####################################################################
#
# Top 5 CPU Consumers Metric Collector
#
# Collects the five process groups consuming the most CPU.
#
# CPU usage is calculated using two process snapshots.
# Processes with identical names are grouped together.
#
# CPU percentage is normalized across logical processors.
#
# Output format: NDJSON
#
# Measurement interval: 30 seconds
# CPU sampling interval: 2 seconds
# Cache export threshold: 5 measurements
#
# Get running job:
# Get-Job -Name "cpu_top5"
#
# Stop job:
# Stop-Job -Name "cpu_top5"
#
#####################################################################

# Set vendor
$Vendor = "Palo Alto"

# Measurement interval in seconds
$timeperiod = 30

# CPU sampling interval in seconds
$interval = 2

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
# Start CPU collection background job
#####################################################################

$ScriptBlock_CPU = {

    param(
        $timeperiod,
        $interval,
        $CacheExportSize,
        $logpath,
        $SharedFolderpath,
        $CurrentDomain,
        $CurrentUser,
        $FileTimestamp,
        $Vendor
    )

    $CmdName = "cpu_top5"

    # Initialize export cache
    $ExportCache = [System.Collections.Generic.List[string]]::new()

    # Number of logical processors
    $cpuCount = [Environment]::ProcessorCount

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
        # STEP 3. COLLECT TOP 5 CPU CONSUMERS
        #################################################################

        # First snapshot
        $startTime = [datetime]::UtcNow

        $start = @{}

        Get-Process |
            Where-Object {
                $null -ne $_.CPU
            } |
            ForEach-Object {

                try {

                    $start[$_.Id] = @{
                        CPU = $_.CPU
                        StartTime = $_.StartTime
                    }
                }
                catch {
                    # Ignore processes that terminate or deny access
                }
            }

        # Wait between CPU snapshots
        Start-Sleep -Seconds $interval

        # Second snapshot
        $end = Get-Process |
            Where-Object {
                $null -ne $_.CPU
            }

        $endTime = [datetime]::UtcNow

        $elapsed = ($endTime - $startTime).TotalSeconds

        # Calculate CPU usage per process
        $results = foreach ($process in $end) {

            if ($start.ContainsKey($process.Id)) {

                $previous = $start[$process.Id]

                try {

                    if ($previous.StartTime -eq $process.StartTime) {

                        $cpuDelta = $process.CPU - $previous.CPU

                        $usage = (
                            $cpuDelta / ($elapsed * $cpuCount)
                        ) * 100

                        [PSCustomObject]@{

                            Name = $process.ProcessName.ToLower()

                            Usage = [math]::Max(0, $usage)
                        }
                    }
                }
                catch {
                    # Ignore inaccessible or terminated processes
                }
            }
        }

        #################################################################
        # STEP 4. GROUP PROCESSES AND SELECT TOP 5
        #################################################################

        $cpu = [ordered]@{}

        $results |
            Group-Object Name |
            ForEach-Object {

                [PSCustomObject]@{

                    Name = $_.Name

                    Usage = (
                        $_.Group |
                            Measure-Object Usage -Sum
                    ).Sum
                }
            } |
            Sort-Object Usage -Descending |
            Select-Object -First 5 |
            ForEach-Object {

                $cpu["$($_.Name)_cpu"] = [math]::Round(
                    $_.Usage,
                    2
                )
            }

        #################################################################
        # STEP 5. BUILD JSON METRIC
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

        # Add top 5 CPU metrics
        foreach ($key in $cpu.Keys) {

            $jsonBase.Add($key, $cpu[$key])
        }

        # Convert to compressed JSON
        $json = $jsonBase | ConvertTo-Json -Compress

        #################################################################
        # STEP 6. EXPORT METRICS TO LOCAL NDJSON FILE
        #################################################################

        $LocalFile = Join-Path `
            -Path $logpath `
            -ChildPath "${CmdName}_${FileTimestamp}_${CurrentUser}.json"

        $json | Out-File `
            -FilePath $LocalFile `
            -Append `
            -Encoding UTF8

        #################################################################
        # STEP 7. ADD METRICS TO EXPORT CACHE
        #################################################################

        $ExportCache.Add($json)

        #################################################################
        # STEP 8. EXPORT CACHE TO SHARED FOLDER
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
        # STEP 9. WAIT UNTIL NEXT MEASUREMENT
        #################################################################

        Start-Sleep -Seconds $timeperiod
    }
}

#####################################################################
# START BACKGROUND JOB
#####################################################################

$JobName = "cpu_top5"

$Job = Start-Job `
    -Name $JobName `
    -ScriptBlock $ScriptBlock_CPU `
    -ArgumentList @(
        $timeperiod,
        $interval,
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