#requires -Version 7.0
<#
.SYNOPSIS
  Sets up c360 sign-in (Microsoft Entra ID with MFA) in YOUR tenant and writes the four sign-in lines into .env.
  Without -Apply it only checks and prints PASS/FAIL lines (changes nothing).
.DESCRIPTION
  Run it yourself, in PowerShell 7, on the computer that runs c360 (it writes .env next to compose.yaml). You sign in to
  Microsoft Graph as a Global Administrator, or as Application Administrator plus Conditional Access Administrator.
  -Apply makes (or fixes, when they exist) exactly these, all named so you can find them:
    1. App registration "Certificates 360 sign-in" (single tenant). Web redirect URIs: http://localhost:3360/auth/callback
       plus <PublicUrl>/auth/callback. ID tokens on (c360 uses the OpenID Connect form_post sign-in: no client secret
       exists, so there is nothing to rotate or leak). Optional ID token claim "amr" (how the person signed in, so c360
       can refuse a sign-in without MFA). Groups claim limited to groups assigned to this app.
       Admin consent for openid and profile, so nobody sees a consent prompt.
    2. Enterprise app with "Assignment required" = Yes: only assigned people and groups can even get a token.
    3. Security group "c360-users" (the people allowed to use c360), with you as its first member, assigned to the app.
       Group assignment needs Entra ID P1; without it the script assigns you directly and lets the groups claim list
       security groups instead (c360 still checks the group).
    4. Conditional Access policy "C360 - Require MFA": all users, this app only, grant = require MFA. Needs Entra ID P1.
       Without P1 the script warns and c360's own check still refuses any sign-in without MFA (the amr claim), with
       Security defaults or per-user MFA giving people the second factor.
    5. .env: C360_AUTH=entra, C360_AUTH_TENANT_ID, C360_AUTH_CLIENT_ID, C360_AUTH_GROUP_ID and, with -PublicUrl,
       C360_PUBLIC_URL (backup first; other lines kept). None of these is a secret.
  Then restart c360 (docker compose up -d). Add more people by adding them to the group.
.PARAMETER PublicUrl
  The https address people open c360 by, for example https://c360.contoso.example:3443. Microsoft returns a sign-in only
  to an https address (http is allowed only for localhost), so a LAN or public address needs c360 to serve https
  (cert.pem + key.pem in C360_TLS_DIR; https on port 3443). Leave it out to sign in only at http://localhost:3360 on the Docker host.
.PARAMETER RemoveUrl
  Addresses c360 no longer uses (for example after moving it to another name): their redirect URIs are taken off the
  app registration, so sign-in cannot return to them.
.EXAMPLE
  pwsh -File .\tools\Register-C360SignIn.ps1 -PublicUrl https://c360.contoso.example:3443            # check only
  pwsh -File .\tools\Register-C360SignIn.ps1 -PublicUrl https://c360.contoso.example:3443 -Apply
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$Check,                                   # same as no -Apply: PASS/FAIL lines only, changes nothing
    [string]$PublicUrl,
    [string[]]$RemoveUrl = @(),
    [string]$TenantId,
    [string]$Repo = (Split-Path -Parent $PSScriptRoot),
    [string]$AppName = 'Certificates 360 sign-in',
    [string]$GroupName = 'c360-users',
    [string]$PolicyName = 'C360 - Require MFA',
    [ValidateSet('enabled', 'enabledForReportingButNotEnforced')][string]$PolicyState = 'enabled',
    [switch]$SkipPolicy,
    [int]$Port = 3360
)
$ErrorActionPreference = 'Stop'
if ($Check) { $Apply = $false }
$GraphAppId = '00000003-0000-0000-c000-000000000000'          # Microsoft Graph (first-party)
$OpenIdScope = '37f7f235-527c-4136-accd-4a02d197296e'          # openid
$ProfileScope = '14dad69e-099b-42c9-810b-d002981feec1'         # profile
$DefaultRole = '00000000-0000-0000-0000-000000000000'          # "Default Access" app role
function Say($m, $c = 'Gray') { Write-Host $m -ForegroundColor $c }
$script:fails = 0
function Pass($m) { Say "PASS  $m" Green }
function Fail($m, $fix) { $script:fails++; Say "FAIL  $m" Red; if ($fix) { Say "      Fix: $fix" Red } }
function Warn($m) { Say "WARN  $m" Yellow }
function G($method, $uri, $body, [switch]$Beta) {
    $p = @{ Method = $method; Uri = "https://graph.microsoft.com/$($Beta ? 'beta' : 'v1.0')$uri"; OutputType = 'PSObject' }
    if ($body) { $p.Body = ($body | ConvertTo-Json -Depth 10); $p.ContentType = 'application/json' }
    Invoke-MgGraphRequest @p
}
function Esc($s) { $s -replace "'", "''" }

# ---- settings ----
if ($PublicUrl) {
    $PublicUrl = $PublicUrl.TrimEnd('/')
    $u = [uri]$PublicUrl
    if ($u.Scheme -ne 'https' -and $u.Host -notin 'localhost', '127.0.0.1') { throw "-PublicUrl must start with https:// (Microsoft returns sign-ins to http only for localhost). Give c360 a certificate (C360_TLS_DIR) and use https://$($u.Authority)." }
}
$redirects = @("http://localhost:$Port/auth/callback") + @(if ($PublicUrl) { "$PublicUrl/auth/callback" })
$dropRedirects = @($RemoveUrl | Where-Object { $_ } | ForEach-Object { "$($_.TrimEnd('/'))/auth/callback" } | Where-Object { $_ -notin $redirects })
$envFile = Join-Path $Repo '.env'
$dotenv = @{}
if (Test-Path $envFile) { foreach ($line in Get-Content $envFile) { if ($line -match '^\s*([A-Z0-9_]+)\s*=\s*([^#]*?)\s*(#.*)?$') { $dotenv[$Matches[1]] = $Matches[2].Trim('"') } } }
if (-not $TenantId) { $TenantId = $dotenv.C360_AUTH_TENANT_ID ? $dotenv.C360_AUTH_TENANT_ID : $dotenv.F360_TENANT_ID }
if (-not (Get-Module -ListAvailable Microsoft.Graph.Authentication)) { throw 'Install the Graph sign-in module first: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser' }

$scopes = $Apply ? @('Application.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All', 'DelegatedPermissionGrant.ReadWrite.All', 'Group.ReadWrite.All', 'Policy.Read.All', 'Policy.ReadWrite.ConditionalAccess', 'User.Read') `
                 : @('Application.Read.All', 'Group.Read.All', 'Policy.Read.All', 'User.Read', 'DelegatedPermissionGrant.Read.All')
$connect = @{ Scopes = $scopes; NoWelcome = $true }
if ($TenantId) { $connect.TenantId = $TenantId }
Connect-MgGraph @connect
$ctx = Get-MgContext
$TenantId = $ctx.TenantId
$me = G GET '/me?$select=id,userPrincipalName'
Say "[$($Apply ? 'APPLY' : 'CHECK')] tenant $TenantId as $($me.userPrincipalName)"

# ---- 1. App registration ----
$app = (G GET "/applications?`$filter=displayName eq '$(Esc $AppName)'").value | Select-Object -First 1
$wantApp = @{
    signInAudience = 'AzureADMyOrg'
    web            = @{ redirectUris = @(); implicitGrantSettings = @{ enableIdTokenIssuance = $true; enableAccessTokenIssuance = $false } }
    optionalClaims = @{ idToken = @(@{ name = 'amr'; essential = $false }); accessToken = @(); saml2Token = @() }
    requiredResourceAccess = @(@{ resourceAppId = $GraphAppId; resourceAccess = @(@{ id = $OpenIdScope; type = 'Scope' }, @{ id = $ProfileScope; type = 'Scope' }) })
}
if ($Apply) {
    $uris = @(@($app.web.redirectUris) + $redirects | Where-Object { $_ -and $_ -notin $dropRedirects } | Select-Object -Unique)
    $wantApp.web.redirectUris = $uris
    if (-not $app) {
        $app = G POST '/applications' (@{ displayName = $AppName; groupMembershipClaims = 'ApplicationGroup' } + $wantApp)
        Say "Created app registration $AppName (client ID $($app.appId))." Green
        Start-Sleep -Seconds 10   # let the new app replicate before the service principal is made
    } else {
        G PATCH "/applications/$($app.id)" $wantApp | Out-Null
        if ($app.groupMembershipClaims -notin 'ApplicationGroup', 'SecurityGroup') { G PATCH "/applications/$($app.id)" @{ groupMembershipClaims = 'ApplicationGroup' } | Out-Null }
        Say "Updated app registration $AppName (client ID $($app.appId))." Green
    }
    $app = G GET "/applications/$($app.id)"
}
if (-not $app) { Fail "App registration '$AppName' not found" 'run this script again with -Apply' }
else {
    Pass "App registration '$AppName', client ID $($app.appId)"
    foreach ($r in $redirects) { if ($app.web.redirectUris -ccontains $r) { Pass "Redirect URI $r" } else { Fail "Redirect URI $r is missing" 'run with -Apply (and the same -PublicUrl)' } }
    foreach ($r in $dropRedirects) { if ($app.web.redirectUris -contains $r) { Fail "Old redirect URI $r is still on the app" 'run with -Apply (and the same -RemoveUrl)' } else { Pass "Old redirect URI $r removed" } }
    if ($app.web.implicitGrantSettings.enableIdTokenIssuance) { Pass 'ID tokens are issued (form_post sign-in, no client secret)' } else { Fail 'ID token issuance is off' 'run with -Apply' }
    if (@($app.optionalClaims.idToken | Where-Object name -eq 'amr').Count) { Pass 'ID token carries the amr claim (c360 checks MFA with it)' } else { Fail 'ID token has no amr optional claim, so c360 refuses every sign-in' 'run with -Apply' }
    if ($app.groupMembershipClaims -in 'ApplicationGroup', 'SecurityGroup') { Pass "Groups claim: $($app.groupMembershipClaims)" } else { Fail "Groups claim is '$($app.groupMembershipClaims)'" 'run with -Apply' }
    if (@($app.passwordCredentials).Count -eq 0 -and @($app.keyCredentials).Count -eq 0) { Pass 'No client secret or certificate on the app (none is needed)' } else { Warn 'The app has a secret or certificate; c360 does not use it, so remove it in the portal.' }
}

# ---- 2. Enterprise app (service principal) and consent ----
$sp = $null
if ($app) {
    $sp = (G GET "/servicePrincipals?`$filter=appId eq '$($app.appId)'").value | Select-Object -First 1
    if ($Apply) {
        if (-not $sp) { $sp = G POST '/servicePrincipals' @{ appId = $app.appId; appRoleAssignmentRequired = $true; tags = @('WindowsAzureActiveDirectoryIntegratedApp') }; Say 'Created the enterprise app.' Green }
        elseif (-not $sp.appRoleAssignmentRequired) { G PATCH "/servicePrincipals/$($sp.id)" @{ appRoleAssignmentRequired = $true } | Out-Null }
        $sp = G GET "/servicePrincipals/$($sp.id)"
    }
    if (-not $sp) { Fail 'Enterprise app (service principal) not found' 'run with -Apply' }
    elseif ($sp.appRoleAssignmentRequired) { Pass 'Enterprise app: assignment required (only assigned people and groups get a token)' }
    else { Fail 'Enterprise app: assignment is NOT required, so anyone in the tenant can get a token' 'run with -Apply' }
}
if ($sp) {
    $graph = (G GET "/servicePrincipals?`$filter=appId eq '$GraphAppId'").value | Select-Object -First 1
    $grant = (G GET "/oauth2PermissionGrants?`$filter=clientId eq '$($sp.id)' and resourceId eq '$($graph.id)' and consentType eq 'AllPrincipals'").value | Select-Object -First 1
    $has = $grant -and (($grant.scope -split ' ') -contains 'openid') -and (($grant.scope -split ' ') -contains 'profile')
    if (-not $has -and $Apply) {
        if ($grant) { G PATCH "/oauth2PermissionGrants/$($grant.id)" @{ scope = (@(($grant.scope -split ' ') + 'openid', 'profile' | Where-Object { $_ } | Select-Object -Unique) -join ' ') } | Out-Null }
        else { G POST '/oauth2PermissionGrants' @{ clientId = $sp.id; consentType = 'AllPrincipals'; resourceId = $graph.id; scope = 'openid profile' } | Out-Null }
        $has = $true; Say 'Granted admin consent for openid and profile.' Green
    }
    if ($has) { Pass 'Admin consent for openid and profile' } else { Fail 'No admin consent for openid and profile (people would see a consent prompt)' 'run with -Apply' }
}

# ---- 3. Group and assignment ----
$group = (G GET "/groups?`$filter=displayName eq '$(Esc $GroupName)'&`$select=id,displayName,securityEnabled").value | Select-Object -First 1
if (-not $group -and $Apply) {
    $group = G POST '/groups' @{ displayName = $GroupName; description = 'People allowed to sign in to Certificates 360 (c360).'; mailEnabled = $false; mailNickname = ($GroupName -replace '[^A-Za-z0-9]', ''); securityEnabled = $true }
    Say "Created security group $GroupName ($($group.id))." Green
    Start-Sleep -Seconds 5
}
if (-not $group) { Fail "Group '$GroupName' not found" 'run with -Apply' }
else {
    Pass "Group '$GroupName', object ID $($group.id)"
    $member = (G GET "/groups/$($group.id)/members?`$select=id&`$top=999").value | Where-Object id -eq $me.id
    if (-not $member -and $Apply) { G POST "/groups/$($group.id)/members/`$ref" @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$($me.id)" } | Out-Null; $member = $true; Say "Added $($me.userPrincipalName) to $GroupName." Green }
    if ($member) { Pass "$($me.userPrincipalName) is in $GroupName" } else { Fail "$($me.userPrincipalName) is not in $GroupName" 'run with -Apply, or add yourself to the group' }
}
if ($sp -and $group) {
    $assigned = (G GET "/servicePrincipals/$($sp.id)/appRoleAssignedTo?`$top=999").value
    $groupAssigned = $assigned | Where-Object principalId -eq $group.id
    $meAssigned = $assigned | Where-Object principalId -eq $me.id
    if (-not $groupAssigned -and $Apply) {
        try { G POST "/servicePrincipals/$($sp.id)/appRoleAssignedTo" @{ principalId = $group.id; resourceId = $sp.id; appRoleId = $DefaultRole } | Out-Null; $groupAssigned = $true; Say "Assigned $GroupName to the app." Green }
        catch {
            Warn "Could not assign the group to the app (group assignment needs Entra ID P1): $($_.Exception.Message.Split([Environment]::NewLine)[0])"
            if (-not $meAssigned) { G POST "/servicePrincipals/$($sp.id)/appRoleAssignedTo" @{ principalId = $me.id; resourceId = $sp.id; appRoleId = $DefaultRole } | Out-Null; $meAssigned = $true; Say "Assigned $($me.userPrincipalName) directly instead." Yellow }
            G PATCH "/applications/$($app.id)" @{ groupMembershipClaims = 'SecurityGroup' } | Out-Null
            Say 'Groups claim set to SecurityGroup so the token still lists the c360 group.' Yellow
        }
    }
    if ($groupAssigned) { Pass "$GroupName is assigned to the app" }
    elseif ($meAssigned) { Warn "$GroupName is not assigned (no Entra ID P1?); $($me.userPrincipalName) is assigned directly. Assign each new person to the enterprise app as well as adding them to the group." }
    else { Fail "Nobody is assigned to the app, so nobody can sign in" 'run with -Apply' }
}

# ---- 4. Conditional Access ----
if ($SkipPolicy) { Warn 'Conditional Access skipped (-SkipPolicy). c360 still refuses any sign-in without MFA (amr claim).' }
elseif ($app) {
    $pol = $null
    try { $pol = (G GET '/identity/conditionalAccess/policies').value | Where-Object displayName -eq $PolicyName | Select-Object -First 1 }
    catch { Warn "Cannot read Conditional Access (needs Entra ID P1 and Policy.Read.All): $($_.Exception.Message.Split([Environment]::NewLine)[0]). c360 still refuses any sign-in without MFA." }
    $wantPol = @{
        displayName = $PolicyName; state = $PolicyState
        conditions = @{ clientAppTypes = @('all'); applications = @{ includeApplications = @($app.appId) }; users = @{ includeUsers = @('All') } }
        grantControls = @{ operator = 'OR'; builtInControls = @('mfa') }
    }
    if ($Apply) {
        try {
            if (-not $pol) { $pol = G POST '/identity/conditionalAccess/policies' $wantPol; Say "Created Conditional Access policy '$PolicyName' ($PolicyState)." Green }
            else { G PATCH "/identity/conditionalAccess/policies/$($pol.id)" $wantPol | Out-Null; Say "Updated Conditional Access policy '$PolicyName' ($PolicyState)." Green }
            $pol = G GET "/identity/conditionalAccess/policies/$($pol.id)"
        } catch { Warn "Could not create the Conditional Access policy (needs Entra ID P1): $($_.Exception.Message.Split([Environment]::NewLine)[0]). c360 still refuses any sign-in without MFA; turn on Security defaults or per-user MFA so people have a second factor." }
    }
    if ($pol) {
        $ok = $pol.state -eq 'enabled' -and ($pol.conditions.applications.includeApplications -contains $app.appId) -and ($pol.grantControls.builtInControls -contains 'mfa')
        if ($ok) { Pass "Conditional Access '$PolicyName' is on and requires MFA for this app" }
        elseif ($pol.state -eq 'enabledForReportingButNotEnforced') { Warn "Conditional Access '$PolicyName' is report-only. c360 still refuses sign-ins without MFA. Run with -Apply -PolicyState enabled to enforce it." }
        else { Fail "Conditional Access '$PolicyName' is $($pol.state) or does not require MFA for this app" 'run with -Apply' }
    } elseif (-not $Apply) { Fail "Conditional Access policy '$PolicyName' not found" 'run with -Apply (needs Entra ID P1; without it, c360 still checks MFA itself)' }
}

# ---- 5. .env ----
if ($app -and $group) {
    $want = [ordered]@{ C360_AUTH = 'entra'; C360_AUTH_TENANT_ID = $TenantId; C360_AUTH_CLIENT_ID = $app.appId; C360_AUTH_GROUP_ID = $group.id }
    if ($PublicUrl) { $want.C360_PUBLIC_URL = $PublicUrl }
    if ($Apply) {
        $lines = @(if (Test-Path $envFile) { Copy-Item $envFile "$envFile.bak-$(Get-Date -Format yyyyMMddHHmmss)"; Get-Content $envFile | Where-Object { -not ($_ -match '^\s*([A-Z0-9_]+)\s*=' -and $Matches[1] -in $want.Keys) } })
        $lines += $want.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }
        Set-Content -LiteralPath $envFile -Value $lines -Encoding utf8NoBOM
        $dotenv = @{}; foreach ($k in $want.Keys) { $dotenv[$k] = $want[$k] }
        Say "Wrote $($want.Keys -join ', ') to $envFile." Green
    }
    foreach ($k in $want.Keys) {
        if ($dotenv[$k] -eq $want[$k]) { Pass ".env $k=$($want[$k])" } else { Fail ".env $k is '$($dotenv[$k])', expected '$($want[$k])'" "run with -Apply (writes $envFile)" }
    }
}

Say ''
if ($script:fails) { Say "$script:fails FAIL line(s).$($Apply ? '' : ' Nothing was changed: run again with -Apply to fix them.')" Red; exit 1 }
Say 'Sign-in is set up. Restart c360 so it reads .env: docker compose up -d' Green
Say "Then open $($PublicUrl ? $PublicUrl : "http://localhost:$Port") , sign in with MFA, and check: the rail shows your name and Sign out." Cyan
