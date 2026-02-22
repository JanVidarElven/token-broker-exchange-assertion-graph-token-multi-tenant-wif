using namespace System.Net

param($Request, $TriggerMetadata)

$VerbosePreference  = "SilentlyContinue"
$ProgressPreference = "SilentlyContinue"

function New-JsonResponse {
    param(
        [int]$StatusCode,
        [hashtable]$Body
    )
    [HttpResponseContext]@{
        StatusCode = $StatusCode
        Headers    = @{ "Content-Type" = "application/json" }
        Body       = ($Body | ConvertTo-Json -Depth 5)
    }
}

function ConvertTo-BoolDefaultFalse {
    param([string]$Value)

    if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
    switch ($Value.Trim().ToLowerInvariant()) {
        "true"  { return $true }
        "false" { return $false }
        default { return $false }  # default to false if malformed, as requested
    }
}

# ----------------------------
# 1) Read tenantId from route (path)
# ----------------------------
$targetTenant = $Request.Params.tenantId
if ([string]::IsNullOrWhiteSpace($targetTenant)) {
    Push-OutputBinding -Name Response -Value (New-JsonResponse -StatusCode 400 -Body @{
        error = "Missing tenantId in route. Use: /api/GetGraphToken/{tenantId}"
    })
    return
}

# Enforce GUID-only
$guidParsed = [guid]::Empty
if (-not [guid]::TryParse($targetTenant, [ref]$guidParsed)) {
    Push-OutputBinding -Name Response -Value (New-JsonResponse -StatusCode 400 -Body @{
        error = "Invalid tenantId. Must be a GUID."
    })
    return
}

# ----------------------------
# 2) Tenant allowlist validation (optional)
# ----------------------------
$restrictTenants = ConvertTo-BoolDefaultFalse -Value $env:RESTRICT_TENANTS

if ($restrictTenants) {
    $allowed = $env:ALLOWED_TENANTS

    if ([string]::IsNullOrWhiteSpace($allowed)) {
        Push-OutputBinding -Name Response -Value (New-JsonResponse -StatusCode 500 -Body @{
            error = "RESTRICT_TENANTS=true but ALLOWED_TENANTS is empty or missing."
        })
        return
    }

    $allowedList = $allowed.Split(",") |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ -ne "" }

    # Normalize: keep only valid GUIDs, and compare as canonical GUID strings
    $allowedGuids = New-Object System.Collections.Generic.HashSet[string]
    foreach ($t in $allowedList) {
        $tmp = [guid]::Empty
        if ([guid]::TryParse($t, [ref]$tmp)) {
            [void]$allowedGuids.Add($tmp.ToString())
        }
    }

    if (-not $allowedGuids.Contains($guidParsed.ToString())) {
        Push-OutputBinding -Name Response -Value (New-JsonResponse -StatusCode 403 -Body @{
            error = "Tenant is not allowed."
        })
        return
    }
}

# ----------------------------
# 3) Validate required app settings
# ----------------------------
$appClientId = $env:APP_CLIENT_ID
if ([string]::IsNullOrWhiteSpace($appClientId)) {
    Push-OutputBinding -Name Response -Value (New-JsonResponse -StatusCode 500 -Body @{
        error = "Missing app setting: APP_CLIENT_ID"
    })
    return
}

# ----------------------------
# 4) Acquire Managed Identity assertion token for api://AzureADTokenExchange
# ----------------------------
# App Service/Functions provides local token service via IDENTITY_ENDPOINT and IDENTITY_HEADER. 
# The audience for the managed identity token exchange is api://AzureADTokenExchange.
$miResource = "api://AzureADTokenExchange"

$identityEndpoint = $env:IDENTITY_ENDPOINT
$identityHeader   = $env:IDENTITY_HEADER

if ([string]::IsNullOrWhiteSpace($identityEndpoint) -or [string]::IsNullOrWhiteSpace($identityHeader)) {
    Push-OutputBinding -Name Response -Value (New-JsonResponse -StatusCode 500 -Body @{
        error = "Managed identity endpoint variables missing. Ensure the Function App has a managed identity enabled."
    })
    return
}

$miHeaders = @{ "X-IDENTITY-HEADER" = $identityHeader }  # SSRF mitigation header

$miUri = "{0}?resource={1}&api-version=2019-08-01" -f $identityEndpoint, [Uri]::EscapeDataString($miResource)

# Select UAMI by client_id if provided. (Supported parameter on the local endpoint.) 
if (-not [string]::IsNullOrWhiteSpace($env:UAMI_CLIENT_ID)) {
    $miUri += "&client_id=$([Uri]::EscapeDataString($env:UAMI_CLIENT_ID))"
}

try {
    $miTokenResponse = Invoke-RestMethod -Method Get -Uri $miUri -Headers $miHeaders
}
catch {
    Push-OutputBinding -Name Response -Value (New-JsonResponse -StatusCode 500 -Body @{
        error = ("Failed to acquire managed identity token: {0}" -f $_.Exception.Message)
    })
    return
}

$assertion = $miTokenResponse.access_token
if ([string]::IsNullOrWhiteSpace($assertion)) {
    Push-OutputBinding -Name Response -Value (New-JsonResponse -StatusCode 500 -Body @{
        error = "Managed identity token response did not contain access_token."
    })
    return
}

# ----------------------------
# 5) Exchange assertion for Graph token in target tenant
# ----------------------------
# Use client credentials flow with:
# - scope=https://graph.microsoft.com/.default (fixed permission set) 
# - client_assertion_type + client_assertion 
$tokenEndpoint = "https://login.microsoftonline.com/$($guidParsed.ToString())/oauth2/v2.0/token"

$body = @{
    client_id             = $appClientId
    scope                 = "https://graph.microsoft.com/.default"
    grant_type            = "client_credentials"
    client_assertion_type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    client_assertion      = $assertion
}

try {
    $graphTokenResponse = Invoke-RestMethod -Method Post -Uri $tokenEndpoint -Body $body -ContentType "application/x-www-form-urlencoded"
}
catch {
    Push-OutputBinding -Name Response -Value (New-JsonResponse -StatusCode 502 -Body @{
        error = ("Token exchange failed: {0}" -f $_.Exception.Message)
    })
    return
}

if ([string]::IsNullOrWhiteSpace($graphTokenResponse.access_token)) {
    Push-OutputBinding -Name Response -Value (New-JsonResponse -StatusCode 502 -Body @{
        error = "Token exchange succeeded but response did not contain access_token."
    })
    return
}

# ----------------------------
# 6) Return token to Caller
# ----------------------------
# Keep response minimal and avoid writing token to logs.
Push-OutputBinding -Name Response -Value (New-JsonResponse -StatusCode 200 -Body @{
    token_type   = $graphTokenResponse.token_type
    expires_in   = $graphTokenResponse.expires_in
    access_token = $graphTokenResponse.access_token
})